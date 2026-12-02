use std::{sync::Arc, time::Duration as StdDuration};

use assert_matches::assert_matches;
use chrono::TimeDelta;
use futures::future::join_all;
use http::{StatusCode, header::CONTENT_TYPE};
use janus_aggregator_core::{
    batch_mode::{AccumulableBatchMode, CollectableBatchMode},
    datastore::{
        Datastore,
        models::{
            AcquiredAggregationJob, AggregationJob, AggregationJobDatastoreId, AggregationJobState,
            BatchAggregation, BatchAggregationState, LeaderStoredReport, Lease, ReportAggregation,
            ReportAggregationState, UnwrittenAggregationJob, merge_batch_aggregations_by_batch,
        },
        task_counters::TaskAggregationCounter,
        test_util::{EphemeralDatastore, ephemeral_datastore},
    },
    task::{
        AggregationMode, AggregatorTask, BatchMode, VerifyKey,
        test_util::{Task, TaskBuilder},
    },
    test_util::noop_meter,
};
use janus_core::{
    Runtime,
    hpke::HpkeKeypair,
    http::test_util::MockExt,
    initialize_rustls,
    messages::DeriveId,
    report_id::ReportIdChecksumExt,
    retries::{ExponentialWithTotalDelayBuilder, test_util::LimitedRetryer},
    test_util::{
        VdafTranscript, install_test_trace_subscriber, run_vdaf, runtime::TestRuntimeManager,
    },
    time::{Clock, DateTimeExt, MockClock, TimeDeltaExt, TimeExt},
    vdaf::{VERIFY_KEY_LENGTH_PRIO3, VdafInstance},
};
use janus_messages::{
    AggregationJobContinueReq, AggregationJobExtension, AggregationJobId,
    AggregationJobInitializeReq, AggregationJobResp, AggregationJobStep, BatchId, Duration,
    Extension, ExtensionType, Interval, MediaType, ReportError, ReportId, ReportIdChecksum,
    ReportMetadata, ReportShare, Role, Time, TimePrecision, VerifyContinue, VerifyInit, VerifyResp,
    VerifyStepResult,
    batch_mode::{BatchMode as BatchModeTrait, LeaderSelected, TimeInterval},
    problem_type::DapProblemType,
};
use mockito::{Matcher, Mock, ServerGuard};
use prio::{
    codec::Encode,
    vdaf::{
        Aggregator, dummy,
        prio3::{Prio3, Prio3Count},
    },
};
use rand::random;
use tokio::time::timeout;

use crate::{
    aggregator::{
        Error,
        aggregation_job_driver::AggregationJobDriver,
        test_util::{
            BATCH_AGGREGATION_SHARD_COUNT, TASK_AGGREGATION_COUNTER_SHARD_COUNT,
            assert_task_aggregation_counter, generate_helper_report_share,
        },
    },
    binary_utils::{Stopper, job_driver::JobDriver},
    cache::HpkeKeypairCache,
};

const DEFAULT_ASYNC_POLL_INTERVAL: StdDuration = StdDuration::from_secs(1);

pub struct AggregationJobDriverTestCase {
    pub task: AggregatorTask,
    pub vdaf: dummy::Vdaf,
    pub transcript: VdafTranscript<0, dummy::Vdaf>,
    pub aggregation_job_init_req: AggregationJobInitializeReq,
    pub aggregation_job_dap_id: AggregationJobId,
    pub aggregation_job_datastore_id: Option<AggregationJobDatastoreId>,
    pub report_metadata: ReportMetadata,
    pub datastore: Arc<Datastore>,
    _ephemeral_datastore: EphemeralDatastore,
    pub mock_server: ServerGuard,
    pub time: Time,
    pub aggregation_parameter: dummy::AggregationParam,
}

impl AggregationJobDriverTestCase {
    pub async fn new() -> Self {
        Self::builder().build().await
    }

    pub fn builder() -> AggregationJobDriverTestCaseBuilder {
        AggregationJobDriverTestCaseBuilder {
            task_builder: TaskBuilder::new(
                BatchMode::TimeInterval,
                AggregationMode::Synchronous,
                VdafInstance::Fake { rounds: 2 },
            ),
            role: Role::Leader,
            vdaf_rounds: 2,
            clock: MockClock::default(),
            aggregation_job_test_state: Some(AggregationJobDriverTestInitialState::Init),
        }
    }

    pub async fn job_driver(
        &self,
    ) -> (
        AggregationJobDriver<ExponentialWithTotalDelayBuilder>,
        Lease<AcquiredAggregationJob>,
    ) {
        let lease = self
            .datastore
            .run_unnamed_tx(|tx| {
                Box::pin(async move {
                    Ok(tx
                        .acquire_incomplete_aggregation_jobs(&StdDuration::from_secs(60), 1)
                        .await
                        .unwrap()
                        .remove(0))
                })
            })
            .await
            .unwrap();

        assert_eq!(lease.leased().task_id(), self.task.id());
        assert_eq!(
            lease.leased().aggregation_job_datastore_id(),
            self.aggregation_job_datastore_id.unwrap(),
        );

        let driver = AggregationJobDriver::new(
            reqwest::Client::builder().build().unwrap(),
            LimitedRetryer::new(1),
            &noop_meter(),
            BATCH_AGGREGATION_SHARD_COUNT,
            TASK_AGGREGATION_COUNTER_SHARD_COUNT,
            HpkeKeypairCache::DEFAULT_REFRESH_INTERVAL,
            DEFAULT_ASYNC_POLL_INTERVAL,
        );

        (driver, lease)
    }

    pub async fn retrieve_state<B: BatchModeTrait>(&self) -> AggregationJobDriverTestState<B> {
        self.datastore
            .run_unnamed_tx(|tx| {
                let vdaf = self.vdaf.clone();
                let task_id = *self.task.id();
                let role = *self.task.role();
                let aggregation_job_datastore_id = self.aggregation_job_datastore_id.unwrap();

                Box::pin(async move {
                    let aggregation_job = tx
                        .get_aggregation_job::<0, B, dummy::Vdaf>(
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    let report_aggregations = tx
                        .get_report_aggregations_for_aggregation_job(
                            &vdaf,
                            &role,
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap();
                    let batch_aggregations = merge_batch_aggregations_by_batch(
                        tx.get_batch_aggregations_for_task::<0, B, dummy::Vdaf>(&vdaf, &task_id)
                            .await
                            .unwrap(),
                    );

                    Ok(AggregationJobDriverTestState {
                        aggregation_job,
                        report_aggregations,
                        batch_aggregations,
                    })
                })
            })
            .await
            .unwrap()
    }

    /// Run the aggregation job driver, returning datastore contents afterward.
    pub async fn step_driver<B: BatchModeTrait>(&self) -> Result<(), Error> {
        let (aggregation_job_driver, lease) = self.job_driver().await;
        let result = aggregation_job_driver
            .step_aggregation_job(
                self.datastore.clone(),
                aggregation_job_driver
                    .make_keypair_cache(&self.datastore)
                    .await,
                lease.clone(),
            )
            .await;
        if result.is_err() {
            self.datastore
                .run_unnamed_tx(|tx| {
                    let lease = lease.clone();
                    Box::pin(async move { tx.release_aggregation_job(&lease, None).await })
                })
                .await
                .unwrap();
        }
        result
    }

    pub async fn step_driver_expecting_states<B: BatchModeTrait>(
        &self,
        expect_aggregation_job_state: AggregationJobState,
        expect_aggregation_job_step: AggregationJobStep,
        expect_report_aggregation_states: &[(
            Option<VerifyResp>,
            ReportAggregationState<0, dummy::Vdaf>,
        )],
        expect_batch_aggregation_states: &[BatchAggregationState<0, dummy::Vdaf>],
    ) {
        let old_state = self.retrieve_state::<B>().await;
        self.step_driver::<B>().await.unwrap();
        let new_state = self.retrieve_state().await;

        old_state.validate_aggregation_job_state_change(
            &new_state,
            expect_aggregation_job_state,
            expect_aggregation_job_step,
        );
        old_state.validate_report_aggregation_state_changes(
            &new_state,
            expect_report_aggregation_states,
        );
        old_state
            .validate_batch_aggregation_state_changes(&new_state, expect_batch_aggregation_states);
    }

    pub async fn abandon_job(&mut self) {
        let (driver, lease) = self.job_driver().await;
        driver
            .abandon_aggregation_job(self.datastore.clone(), lease)
            .await
            .unwrap();
    }

    pub async fn mocked_aggregation_job_creation(&mut self, response: &AggregationJobResp) -> Mock {
        self.mocked_aggregation_job_creation_base()
            .with_aggregation_job_location(
                *self.task.id(),
                self.aggregation_job_dap_id,
                AggregationJobStep::from(0),
            )
            .with_header(CONTENT_TYPE.as_str(), AggregationJobResp::MEDIA_TYPE)
            .with_body(response.get_encoded().unwrap())
            .create_async()
            .await
    }

    pub fn mocked_aggregation_job_creation_base(&mut self) -> Mock {
        self.mock_server
            .mock(
                "POST",
                self.task.aggregation_job_creation_uri().unwrap().path(),
            )
            .match_authentication_token(self.task.aggregator_auth_token().unwrap())
            .match_header(
                CONTENT_TYPE.as_str(),
                AggregationJobInitializeReq::MEDIA_TYPE,
            )
    }

    pub async fn mocked_aggregation_job_continuation(
        &mut self,
        response: &AggregationJobResp,
    ) -> Mock {
        self.mocked_aggregation_job_continuation_base()
            .with_status(200)
            .with_header(CONTENT_TYPE.as_str(), AggregationJobResp::MEDIA_TYPE)
            .with_body(response.get_encoded().unwrap())
            .create_async()
            .await
    }

    pub fn mocked_aggregation_job_continuation_base(&mut self) -> Mock {
        self.mock_server
            .mock(
                "POST",
                self.task
                    .aggregation_job_uri(self.aggregation_job_dap_id, None)
                    .unwrap()
                    .path(),
            )
            .match_authentication_token(self.task.aggregator_auth_token().unwrap())
            .match_header(CONTENT_TYPE.as_str(), AggregationJobContinueReq::MEDIA_TYPE)
    }

    pub async fn mocked_aggregation_job_poll(
        &mut self,
        response: Option<&AggregationJobResp>,
        step: u16,
    ) -> Mock {
        let mut mock = self
            .mock_server
            .mock(
                "GET",
                self.task
                    .aggregation_job_uri(self.aggregation_job_dap_id, None)
                    .unwrap()
                    .path(),
            )
            .match_authentication_token(self.task.aggregator_auth_token().unwrap())
            .match_query(format!("step={step}").as_str())
            .with_status(200);
        if let Some(response) = response {
            mock = mock
                .with_body(response.get_encoded().unwrap())
                .with_header(CONTENT_TYPE.as_str(), AggregationJobResp::MEDIA_TYPE);
        } else {
            mock = mock.with_aggregation_job_location(
                *self.task.id(),
                self.aggregation_job_dap_id,
                AggregationJobStep::from(step),
            );
        }

        mock.create_async().await
    }

    pub async fn mocked_aggregation_job_delete(&mut self, status: usize) -> Mock {
        self.mock_server
            .mock(
                "DELETE",
                self.task
                    .aggregation_job_uri(self.aggregation_job_dap_id, None)
                    .unwrap()
                    .path(),
            )
            .with_status(status)
            .create_async()
            .await
    }
}

pub struct AggregationJobDriverTestState<B: BatchModeTrait> {
    pub aggregation_job: AggregationJob<0, B, dummy::Vdaf>,
    pub report_aggregations: Vec<ReportAggregation<0, dummy::Vdaf>>,
    pub batch_aggregations: Vec<BatchAggregation<0, B, dummy::Vdaf>>,
}

impl<B: BatchModeTrait> AggregationJobDriverTestState<B> {
    /// Validate that `new_state` represents this state, with the expected state changes applied.
    #[track_caller]
    pub fn validate_aggregation_job_state_change(
        &self,
        new_state: &Self,
        expect_aggregation_job_state: AggregationJobState,
        expect_aggregation_job_step: AggregationJobStep,
    ) {
        assert_eq!(
            new_state.aggregation_job,
            self.aggregation_job
                .clone()
                .with_state(expect_aggregation_job_state)
                .with_step(expect_aggregation_job_step)
        );
    }

    pub fn validate_report_aggregation_state_changes(
        &self,
        new_state: &Self,
        expect_report_aggregation_states: &[(
            Option<VerifyResp>,
            ReportAggregationState<0, dummy::Vdaf>,
        )],
    ) {
        assert_eq!(
            self.report_aggregations.len(),
            new_state.report_aggregations.len()
        );
        assert_eq!(
            self.report_aggregations.len(),
            expect_report_aggregation_states.len()
        );

        let updated_report_aggregations: Vec<_> = self
            .report_aggregations
            .clone()
            .into_iter()
            .zip(expect_report_aggregation_states)
            .map(|(ra, (expect_last_verify_resp, expect_ra_state))| {
                ra.with_last_verify_resp(expect_last_verify_resp.clone())
                    .with_state(expect_ra_state.clone())
            })
            .collect();
        assert_eq!(new_state.report_aggregations, updated_report_aggregations);
    }

    pub fn validate_batch_aggregation_state_changes(
        &self,
        new_state: &Self,
        expect_batch_aggregation_states: &[BatchAggregationState<0, dummy::Vdaf>],
    ) {
        assert_eq!(
            self.batch_aggregations.len(),
            new_state.batch_aggregations.len()
        );
        assert_eq!(
            self.batch_aggregations.len(),
            expect_batch_aggregation_states.len()
        );

        let updated_batch_aggregations: Vec<_> = self
            .batch_aggregations
            .clone()
            .into_iter()
            .zip(expect_batch_aggregation_states)
            .map(|(ba, expect_state)| ba.with_state(expect_state.clone()))
            .collect();

        assert_eq!(new_state.batch_aggregations, updated_batch_aggregations);
    }
}

/// Initial states a test case can be provisioned with.
#[derive(Clone, Copy)]
pub enum AggregationJobDriverTestInitialState {
    /// New job, ready to send AggregationJobInitReq
    Init,
    /// Job has sent AggregationJobInitReq, handling was deferred, can be polled
    PollInit,
    /// Helper has deferred initialization
    HelperInitProcessing,
    /// Job has been stepped from init, ready to send AggregationJobContinueReq
    Continue,
    /// Helper has deferred continuaton
    HelperContinueProcessing,
    /// Job has been stepped from init, handling was deferred, can be polled
    PollContinue,
}

pub struct AggregationJobDriverTestCaseBuilder {
    task_builder: TaskBuilder,
    role: Role,
    vdaf_rounds: u32,
    clock: MockClock,
    aggregation_job_test_state: Option<AggregationJobDriverTestInitialState>,
}

impl AggregationJobDriverTestCaseBuilder {
    pub async fn build(self) -> AggregationJobDriverTestCase {
        install_test_trace_subscriber();
        initialize_rustls();
        let mock_server = mockito::Server::new_async().await;

        let ephemeral_datastore = ephemeral_datastore().await;
        let datastore = Arc::new(ephemeral_datastore.datastore(self.clock.clone()).await);
        let hpke_keypair = datastore.put_hpke_key().await.unwrap();

        let vdaf = dummy::Vdaf::new(self.vdaf_rounds);
        let task = self
            .task_builder
            .with_vdaf(VdafInstance::Fake {
                rounds: self.vdaf_rounds,
            })
            .with_helper_aggregator_endpoint(mock_server.url().parse().unwrap())
            .with_aggregator_auth_token(random())
            .build();
        let role_task = match self.role {
            Role::Leader => task.leader_view().unwrap(),
            Role::Helper => task.helper_view().unwrap(),
            _ => panic!("unexpected role"),
        };

        let verify_key: VerifyKey<0> = task.vdaf_verify_key().unwrap();
        let aggregation_parameter = dummy::AggregationParam(7);
        let time = self.clock.now().to_time(task.time_precision());
        let time_interval_batch_identifier = TimeInterval::to_batch_identifier(&(), &time).unwrap();
        let leader_selected_batch_id: BatchId = random();
        let report_metadata = ReportMetadata::new(random(), time, Vec::new());

        let transcript = run_vdaf(
            &vdaf,
            task.id(),
            verify_key.as_bytes(),
            &aggregation_parameter,
            report_metadata.id(),
            &13,
        );

        let leader_report = LeaderStoredReport::generate(
            *task.id(),
            task.task_configuration(),
            report_metadata.clone(),
            hpke_keypair.config(),
            Vec::new(),
            &transcript,
        );

        let helper_report = generate_helper_report_share::<dummy::Vdaf>(
            *task.id(),
            task.task_configuration(),
            report_metadata,
            hpke_keypair.config(),
            &transcript.public_share,
            Vec::new(),
            &transcript.helper_input_share,
        );

        let aggregation_job_dap_id: AggregationJobId = random();

        let aggregation_job_datastore_id = datastore
            .run_unnamed_tx(|tx| {
                let task = role_task.clone();
                let transcript = transcript.clone();
                let report = leader_report.clone();
                let helper_report = helper_report.clone();

                Box::pin(async move {
                    tx.put_aggregator_task(&task).await.unwrap();

                    tx.put_scrubbed_report(
                        task.id(),
                        report.metadata().id(),
                        report.metadata().time(),
                    )
                    .await
                    .unwrap();

                    tx.mark_report_aggregated(task.id(), report.metadata().id())
                        .await
                        .unwrap();

                    let aggregation_job_test_state = match self.aggregation_job_test_state {
                        Some(s) => s,
                        None => return Ok(None),
                    };

                    let aggregation_job_state = match aggregation_job_test_state {
                        AggregationJobDriverTestInitialState::Init => {
                            AggregationJobState::LeaderInit
                        }
                        AggregationJobDriverTestInitialState::PollInit
                        | AggregationJobDriverTestInitialState::Continue
                        | AggregationJobDriverTestInitialState::PollContinue
                        | AggregationJobDriverTestInitialState::HelperInitProcessing
                        | AggregationJobDriverTestInitialState::HelperContinueProcessing => {
                            AggregationJobState::Active {
                                helper_aggregation_job_id: aggregation_job_dap_id,
                            }
                        }
                    };

                    let aggregation_job_step = match aggregation_job_test_state {
                        AggregationJobDriverTestInitialState::Init
                        | AggregationJobDriverTestInitialState::PollInit
                        | AggregationJobDriverTestInitialState::HelperInitProcessing => {
                            AggregationJobStep::from(0)
                        }
                        AggregationJobDriverTestInitialState::Continue
                        | AggregationJobDriverTestInitialState::PollContinue
                        | AggregationJobDriverTestInitialState::HelperContinueProcessing => {
                            AggregationJobStep::from(1)
                        }
                    };

                    let aggregation_job_datastore_id = match task.batch_mode() {
                        BatchMode::TimeInterval => {
                            tx.put_batch_aggregation(&BatchAggregation::<
                                0,
                                TimeInterval,
                                dummy::Vdaf,
                            >::new(
                                *task.id(),
                                time_interval_batch_identifier,
                                aggregation_parameter,
                                0,
                                Interval::minimal(time).unwrap(),
                                BatchAggregationState::Aggregating {
                                    aggregate_share: None,
                                    report_count: 0,
                                    checksum: ReportIdChecksum::default(),
                                    aggregation_jobs_created: 1,
                                    aggregation_jobs_terminated: 0,
                                },
                            ))
                            .await
                            .unwrap();

                            tx.put_aggregation_job(&UnwrittenAggregationJob::<
                                0,
                                TimeInterval,
                                dummy::Vdaf,
                            >::new(
                                *task.id(),
                                aggregation_parameter,
                                (),
                                Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                                aggregation_job_state,
                                aggregation_job_step,
                            ))
                            .await
                            .unwrap()
                        }
                        BatchMode::LeaderSelected { .. } => {
                            tx.put_batch_aggregation(&BatchAggregation::<
                                0,
                                LeaderSelected,
                                dummy::Vdaf,
                            >::new(
                                *task.id(),
                                leader_selected_batch_id,
                                aggregation_parameter,
                                0,
                                Interval::minimal(time).unwrap(),
                                BatchAggregationState::Aggregating {
                                    aggregate_share: None,
                                    report_count: 0,
                                    checksum: ReportIdChecksum::default(),
                                    aggregation_jobs_created: 1,
                                    aggregation_jobs_terminated: 0,
                                },
                            ))
                            .await
                            .unwrap();

                            tx.put_aggregation_job(&UnwrittenAggregationJob::<
                                0,
                                LeaderSelected,
                                dummy::Vdaf,
                            >::new(
                                *task.id(),
                                aggregation_parameter,
                                leader_selected_batch_id,
                                Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                                aggregation_job_state,
                                aggregation_job_step,
                            ))
                            .await
                            .unwrap()
                        }
                    };

                    if let AggregationJobDriverTestInitialState::Init = aggregation_job_test_state {
                        tx.put_report_aggregation(
                            &report
                                .as_leader_init_report_aggregation(aggregation_job_datastore_id, 0),
                        )
                        .await
                        .unwrap();
                    } else {
                        let report_aggregation_state = match aggregation_job_test_state {
                            AggregationJobDriverTestInitialState::Init => {
                                panic!("state handled above")
                            }
                            AggregationJobDriverTestInitialState::PollInit => {
                                ReportAggregationState::LeaderPollInit {
                                    verify_state: *transcript.leader_verify_transitions[0]
                                        .verify_state(),
                                }
                            }
                            AggregationJobDriverTestInitialState::Continue => {
                                ReportAggregationState::LeaderContinue {
                                    continuation: transcript.leader_verify_transitions[1]
                                        .continuation
                                        .clone()
                                        .unwrap(),
                                }
                            }
                            AggregationJobDriverTestInitialState::PollContinue => {
                                ReportAggregationState::LeaderPollContinue {
                                    continuation: transcript.leader_verify_transitions[1]
                                        .continuation
                                        .clone()
                                        .unwrap(),
                                }
                            }
                            AggregationJobDriverTestInitialState::HelperInitProcessing => {
                                ReportAggregationState::HelperInitProcessing {
                                    verify_init: VerifyInit::new(
                                        helper_report,
                                        transcript.leader_verify_transitions[0]
                                            .message()
                                            .unwrap()
                                            .clone(),
                                    ),
                                    require_taskbind_extension: false,
                                }
                            }
                            AggregationJobDriverTestInitialState::HelperContinueProcessing => {
                                ReportAggregationState::HelperContinueProcessing {
                                    verify_state: *transcript.helper_verify_transitions[0]
                                        .verify_state(),
                                    verify_continue: VerifyContinue::new(
                                        *report.metadata().id(),
                                        transcript.leader_verify_transitions[1]
                                            .message()
                                            .unwrap()
                                            .clone(),
                                    ),
                                }
                            }
                        };

                        tx.put_report_aggregation(&ReportAggregation::<0, dummy::Vdaf>::new(
                            *task.id(),
                            aggregation_job_datastore_id,
                            *report.metadata().id(),
                            *report.metadata().time(),
                            0,
                            None,
                            report_aggregation_state,
                        ))
                        .await
                        .unwrap()
                    }

                    Ok(Some(aggregation_job_datastore_id))
                })
            })
            .await
            .unwrap();

        let aggregation_job_extensions = match role_task.batch_mode() {
            BatchMode::TimeInterval => Vec::new(),
            BatchMode::LeaderSelected { .. } => {
                Vec::from([AggregationJobExtension::leader_selected_batch_id(
                    &leader_selected_batch_id,
                )])
            }
        };
        let aggregation_job_init_req = AggregationJobInitializeReq::new(
            0,
            aggregation_parameter.get_encoded().unwrap(),
            aggregation_job_extensions,
            Vec::from([VerifyInit::new(
                ReportShare::new(
                    leader_report.metadata().clone(),
                    leader_report.public_share().get_encoded().unwrap(),
                    leader_report.helper_encrypted_input_share().clone(),
                ),
                transcript.leader_verify_transitions[0]
                    .message()
                    .unwrap()
                    .clone(),
            )]),
        );

        AggregationJobDriverTestCase {
            datastore,
            _ephemeral_datastore: ephemeral_datastore,
            aggregation_job_init_req,
            mock_server,
            task: role_task,
            vdaf,
            aggregation_job_datastore_id,
            report_metadata: leader_report.metadata().clone(),
            transcript,
            time,
            aggregation_parameter,
            aggregation_job_dap_id,
        }
    }

    pub fn with_role(self, role: Role) -> Self {
        Self { role, ..self }
    }

    pub fn with_vdaf_rounds(self, vdaf_rounds: u32) -> Self {
        Self {
            vdaf_rounds,
            ..self
        }
    }

    pub fn with_clock(self, clock: MockClock) -> Self {
        Self { clock, ..self }
    }

    pub fn with_aggregation_job_test_state(
        self,
        aggregation_job_test_state: Option<AggregationJobDriverTestInitialState>,
    ) -> Self {
        Self {
            aggregation_job_test_state,
            ..self
        }
    }

    pub fn build_task<F: FnMut(TaskBuilder) -> TaskBuilder>(self, mut f: F) -> Self {
        Self {
            task_builder: f(self.task_builder),
            ..self
        }
    }
}
