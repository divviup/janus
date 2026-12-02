// allow reference to dummy::Vdaf's public share, which has the unit type
#![allow(clippy::unit_arg)]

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
    task::{AggregationMode, AggregatorTask, BatchMode, VerifyKey, test_util::TaskBuilder},
    test_util::noop_meter,
};
use janus_core::{
    Runtime,
    hpke::HpkeKeypair,
    http::test_util::MockExt,
    initialize_rustls,
    messages::DeriveId,
    report_id::ReportIdChecksumExt,
    retries::test_util::LimitedRetryer,
    test_util::{install_test_trace_subscriber, run_vdaf, runtime::TestRuntimeManager},
    time::{Clock, DateTimeExt, MockClock, TimeDeltaExt, TimeExt},
    vdaf::{VERIFY_KEY_LENGTH_PRIO3, VdafInstance},
};
use janus_messages::{
    AggregationJobContinueReq, AggregationJobExtension, AggregationJobInitializeReq,
    AggregationJobResp, AggregationJobStep, Duration, Extension, ExtensionType, Interval,
    MediaType, ReportError, ReportIdChecksum, ReportMetadata, ReportShare, Role, Time,
    TimePrecision, VerifyContinue, VerifyInit, VerifyResp, VerifyStepResult,
    batch_mode::{LeaderSelected, TimeInterval},
    problem_type::DapProblemType,
};
use mockito::ServerGuard;
use prio::{
    codec::Encode,
    vdaf::{
        Aggregator, Vdaf, dummy,
        prio3::{Prio3, Prio3Count},
    },
};
use rand::random;
use tokio::time::timeout;

use crate::{
    aggregator::{
        Error,
        aggregation_job_driver::{
            AggregationJobDriver,
            test_case::{AggregationJobDriverTestCase, AggregationJobTestState},
        },
        test_util::{
            BATCH_AGGREGATION_SHARD_COUNT, TASK_AGGREGATION_COUNTER_SHARD_COUNT,
            assert_task_aggregation_counter, generate_helper_report_share,
        },
    },
    binary_utils::{Stopper, job_driver::JobDriver},
    cache::HpkeKeypairCache,
};

const DEFAULT_ASYNC_POLL_INTERVAL: StdDuration = StdDuration::from_secs(1);

#[tokio::test]
async fn aggregation_job_driver() {
    // This is a minimal test that AggregationJobDriver::run() will successfully find
    // aggregation jobs & step them to completion. More detailed tests of the aggregation job
    // creation logic are contained in other tests which do not exercise the job-acquiry loop.
    // Note that we actually step twice to ensure that lease-release & re-acquiry works as
    // expected.

    let mut test_case = AggregationJobDriverTestCase::new().await;

    let report_errors = [
        ReportError::BatchCollected,
        ReportError::ReportReplayed,
        ReportError::ReportDropped,
        ReportError::HpkeUnknownConfigId,
        ReportError::HpkeDecryptError,
        ReportError::VdafVerifyError,
        ReportError::TaskNotStarted,
        ReportError::TaskExpired,
        ReportError::InvalidMessage,
        ReportError::ReportTooEarly,
    ];
    let mut rejected_reports: Vec<_> = report_errors
        .into_iter()
        .map(|verify_error| {
            let rejected_report_metadata =
                ReportMetadata::new(random(), test_case.time, Vec::new());
            let rejected_transcript = run_vdaf(
                &test_case.vdaf,
                test_case.task.id(),
                test_case.task.vdaf_verify_key().unwrap().as_bytes(),
                &test_case.aggregation_parameter,
                rejected_report_metadata.id(),
                &13,
            );
            let rejected_report = LeaderStoredReport::generate(
                *test_case.task.id(),
                test_case.task.task_configuration(),
                rejected_report_metadata,
                HpkeKeypair::test().config(),
                Vec::new(),
                &rejected_transcript,
            );

            (rejected_report, verify_error)
        })
        .collect();
    rejected_reports.sort_by_key(|(report, _)| *report.metadata().id());

    let mut expected_report_states =
        Vec::from([(None, ReportAggregationState::<0, dummy::Vdaf>::Finished)]);
    for (_, report_error) in &rejected_reports {
        expected_report_states.push((
            None,
            ReportAggregationState::Failed {
                report_error: *report_error,
            },
        ));
    }

    test_case
        .datastore
        .run_unnamed_tx(|tx| {
            let rejected_reports = rejected_reports.clone();
            let job_id = test_case.aggregation_job_datastore_id.unwrap();

            Box::pin(async move {
                for (rejected_report, _) in &rejected_reports {
                    tx.put_client_report(rejected_report).await.unwrap();
                    tx.scrub_client_report(
                        rejected_report.task_id(),
                        rejected_report.metadata().id(),
                    )
                    .await
                    .unwrap();
                    tx.mark_report_aggregated(
                        rejected_report.task_id(),
                        rejected_report.metadata().id(),
                    )
                    .await
                    .unwrap();
                }

                for (ord, (rejected_report, _)) in rejected_reports.iter().enumerate() {
                    tx.put_report_aggregation(
                        &rejected_report.as_leader_init_report_aggregation(job_id, ord as u64 + 1),
                    )
                    .await
                    .unwrap();
                }

                Ok(())
            })
        })
        .await
        .unwrap();

    // Setup: prepare mocked HTTP responses.
    let helper_create_mock = test_case
        .mocked_aggregation_job_creation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Continue {
                    message: test_case.transcript.helper_verify_transitions[0]
                        .message()
                        .unwrap()
                        .clone(),
                },
            )])
            .into_iter()
            .chain(
                // Simulate helper rejecting the remaining reports due to various ReportErrors
                rejected_reports
                    .iter()
                    .map(|(rejected_report, report_error)| {
                        VerifyResp::new(
                            *rejected_report.metadata().id(),
                            VerifyStepResult::Reject(*report_error),
                        )
                    }),
            )
            .collect(),
        })
        .await;

    test_case.step_driver::<TimeInterval>().await.unwrap();
    helper_create_mock.assert_async().await;

    let helper_continue_mock = test_case
        .mocked_aggregation_job_continuation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Finished,
            )]),
        })
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(2),
            &expected_report_states,
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_aggregate_share),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;
    helper_continue_mock.assert_async().await;

    let got_rejected_report_aggregations = test_case
        .datastore
        .run_unnamed_tx(|tx| {
            let vdaf = test_case.vdaf.clone();
            let task_id = *test_case.task.id();
            let aggregation_job_datastore_id = test_case.aggregation_job_datastore_id.unwrap();
            let rejected_reports = rejected_reports.clone();

            Box::pin(async move {
                let mut rejected_report_aggregations = Vec::new();
                for (rejected_report, _) in rejected_reports {
                    let rejected_report_aggregation = tx
                        .get_report_aggregation_by_report_id(
                            &vdaf,
                            &Role::Leader,
                            &task_id,
                            aggregation_job_datastore_id,
                            rejected_report.metadata().id(),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    rejected_report_aggregations.push(rejected_report_aggregation);
                }

                rejected_report_aggregations.sort_by_key(|ra| *ra.report_id());

                Ok(rejected_report_aggregations)
            })
        })
        .await
        .unwrap();

    for ((_, report_error), got_rejected_report_aggregation) in rejected_reports
        .iter()
        .zip(got_rejected_report_aggregations)
    {
        assert_eq!(
            got_rejected_report_aggregation.state(),
            &ReportAggregationState::Failed {
                report_error: *report_error
            }
        )
    }

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::new_with_values(
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_time_interval_aggregation_job_init_single_step() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .with_vdaf_rounds(1)
        .build()
        .await;

    let repeated_public_extension_report = LeaderStoredReport::generate(
        *test_case.task.id(),
        test_case.task.task_configuration(),
        ReportMetadata::new(
            random(),
            test_case.time,
            Vec::from([
                Extension::new(ExtensionType::Taskbind, Vec::new()),
                Extension::new(ExtensionType::Taskbind, Vec::new()),
            ]),
        ),
        HpkeKeypair::test().config(),
        Vec::new(),
        &test_case.transcript,
    );
    let repeated_private_extension_report = LeaderStoredReport::generate(
        *test_case.task.id(),
        test_case.task.task_configuration(),
        ReportMetadata::new(random(), test_case.time, Vec::new()),
        HpkeKeypair::test().config(),
        Vec::from([
            Extension::new(ExtensionType::Taskbind, Vec::new()),
            Extension::new(ExtensionType::Taskbind, Vec::new()),
        ]),
        &test_case.transcript,
    );
    let repeated_public_private_extension_report = LeaderStoredReport::generate(
        *test_case.task.id(),
        test_case.task.task_configuration(),
        ReportMetadata::new(
            random(),
            test_case.time,
            Vec::from([Extension::new(ExtensionType::Taskbind, Vec::new())]),
        ),
        HpkeKeypair::test().config(),
        Vec::from([Extension::new(ExtensionType::Taskbind, Vec::new())]),
        &test_case.transcript,
    );

    test_case
        .datastore
        .run_unnamed_tx(|tx| {
            let task_id = *test_case.task.id();
            let aggregation_job_datastore_id = test_case.aggregation_job_datastore_id.unwrap();
            let repeated_public_extension_report = repeated_public_extension_report.clone();
            let repeated_private_extension_report = repeated_private_extension_report.clone();
            let repeated_public_private_extension_report =
                repeated_public_private_extension_report.clone();

            Box::pin(async move {
                for report in [
                    &repeated_public_extension_report,
                    &repeated_private_extension_report,
                    &repeated_public_private_extension_report,
                ] {
                    tx.put_client_report(report).await.unwrap();
                    tx.scrub_client_report(&task_id, report.metadata().id())
                        .await
                        .unwrap();
                }

                for (ord, report) in [
                    &repeated_public_extension_report,
                    &repeated_private_extension_report,
                    &repeated_public_private_extension_report,
                ]
                .iter()
                .enumerate()
                {
                    tx.put_report_aggregation(&report.as_leader_init_report_aggregation(
                        aggregation_job_datastore_id,
                        ord as u64 + 1,
                    ))
                    .await
                    .unwrap();
                }

                Ok(())
            })
        })
        .await
        .unwrap();

    // Setup: prepare mocked HTTP response. (first an error response, then a success)
    // (This is fragile in that it expects the leader request to be deterministically encoded.
    // It would be nicer to retrieve the request bytes from the mock, then do our own parsing &
    // verification -- but mockito does not expose this functionality at time of writing.)
    let mocked_aggregate_failure = test_case
        .mock_server
        .mock(
            "POST",
            test_case
                .task
                .aggregation_job_creation_uri()
                .unwrap()
                .path(),
        )
        .with_status(500)
        .with_header("Content-Type", "application/problem+json")
        .with_body("{\"type\": \"urn:ietf:params:ppm:dap:error:unauthorizedRequest\"}")
        .create_async()
        .await;
    let mocked_aggregate_success = test_case
        .mocked_aggregation_job_creation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Continue {
                    message: test_case.transcript.helper_verify_transitions[0]
                        .message()
                        .unwrap()
                        .clone(),
                },
            )]),
        })
        .await;

    // Run: create an aggregation job driver & try to step the aggregation we've created twice.
    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(1),
            &[
                (None, ReportAggregationState::Finished),
                (
                    None,
                    ReportAggregationState::Failed {
                        report_error: ReportError::InvalidMessage,
                    },
                ),
                (
                    None,
                    ReportAggregationState::Failed {
                        report_error: ReportError::InvalidMessage,
                    },
                ),
                (
                    None,
                    ReportAggregationState::Failed {
                        report_error: ReportError::InvalidMessage,
                    },
                ),
            ],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_output_share.clone().into()),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    mocked_aggregate_failure.assert_async().await;
    mocked_aggregate_success.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_time_interval_aggregation_job_init_two_steps() {
    let mut test_case = AggregationJobDriverTestCase::new().await;

    let mocked_aggregation_job_creation = test_case
        .mocked_aggregation_job_creation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Continue {
                    message: test_case.transcript.helper_verify_transitions[0]
                        .message()
                        .unwrap()
                        .clone(),
                },
            )]),
        })
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(1),
            &[(
                None,
                ReportAggregationState::LeaderContinue {
                    continuation: test_case.transcript.leader_verify_transitions[1]
                        .continuation
                        .clone()
                        .unwrap(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_aggregation_job_creation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(0),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_time_interval_aggregation_job_init_partially_garbage_collected() {
    // This is a regression test for https://github.com/divviup/janus/issues/2464.
    let time_precision_const = TimePrecision::from_seconds(10);
    let oldest_allowed_report_timestamp =
        Time::from_seconds_since_epoch(1000, &time_precision_const);
    let report_expiry_age = Duration::from_seconds(500, &time_precision_const);
    let clock = MockClock::new(
        oldest_allowed_report_timestamp.as_seconds_since_epoch(&time_precision_const),
    );

    let mut test_case = AggregationJobDriverTestCase::builder()
        .with_clock(clock.clone())
        .with_aggregation_job_test_state(None)
        .with_vdaf_rounds(1)
        .build_task(|task_builder| {
            task_builder
                .with_time_precision(time_precision_const)
                .with_report_expiry_age(Some(report_expiry_age))
        })
        .build()
        .await;

    let gc_eligible_time = oldest_allowed_report_timestamp
        .sub_timedelta(
            &TimeDelta::try_seconds_unsigned(3 * time_precision_const.as_seconds()).unwrap(),
            &time_precision_const,
        )
        .unwrap();
    let gc_eligible_batch_identifier =
        TimeInterval::to_batch_identifier(&(), &gc_eligible_time).unwrap();
    let gc_eligible_report_metadata = ReportMetadata::new(random(), gc_eligible_time, Vec::new());

    let gc_ineligible_time = oldest_allowed_report_timestamp
        .add_timedelta(
            &TimeDelta::try_seconds_unsigned(3 * time_precision_const.as_seconds()).unwrap(),
            &time_precision_const,
        )
        .unwrap();
    let gc_ineligible_batch_identifier =
        TimeInterval::to_batch_identifier(&(), &gc_ineligible_time).unwrap();
    let gc_ineligible_report_metadata =
        ReportMetadata::new(random(), gc_ineligible_time, Vec::new());

    let gc_eligible_transcript = run_vdaf(
        &test_case.vdaf,
        test_case.task.id(),
        &test_case.task.vdaf_verify_key().unwrap().as_bytes(),
        &test_case.aggregation_parameter,
        gc_eligible_report_metadata.id(),
        &13,
    );
    let gc_ineligible_transcript = run_vdaf(
        &test_case.vdaf,
        test_case.task.id(),
        &test_case.task.vdaf_verify_key().unwrap().as_bytes(),
        &test_case.aggregation_parameter,
        gc_ineligible_report_metadata.id(),
        &13,
    );

    let helper_hpke_keypair = HpkeKeypair::test();
    let gc_eligible_report = LeaderStoredReport::generate(
        *test_case.task.id(),
        test_case.task.task_configuration(),
        gc_eligible_report_metadata,
        helper_hpke_keypair.config(),
        Vec::new(),
        &gc_eligible_transcript,
    );
    let gc_ineligible_report = LeaderStoredReport::generate(
        *test_case.task.id(),
        test_case.task.task_configuration(),
        gc_ineligible_report_metadata,
        helper_hpke_keypair.config(),
        Vec::new(),
        &gc_ineligible_transcript,
    );

    let aggregation_job_datastore_id = test_case
        .datastore
        .run_unnamed_tx(|tx| {
            let task_id = *test_case.task.id();
            let gc_eligible_report = gc_eligible_report.clone();
            let gc_ineligible_report = gc_ineligible_report.clone();

            Box::pin(async move {
                tx.put_scrubbed_report(
                    gc_eligible_report.task_id(),
                    gc_eligible_report.metadata().id(),
                    gc_eligible_report.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    gc_ineligible_report.task_id(),
                    gc_ineligible_report.metadata().id(),
                    gc_ineligible_report.metadata().time(),
                )
                .await
                .unwrap();

                let aggregation_job_datastore_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            task_id,
                            test_case.aggregation_parameter,
                            (),
                            Interval::new(
                                gc_eligible_time,
                                Duration::from_chrono(
                                    gc_ineligible_time
                                        .difference_as_time_delta(
                                            &gc_eligible_time,
                                            &time_precision_const,
                                        )
                                        .unwrap()
                                        .round_up(&time_precision_const.to_chrono().unwrap())
                                        .unwrap(),
                                    &time_precision_const,
                                ),
                            )
                            .unwrap(),
                            AggregationJobState::LeaderInit,
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();
                tx.put_report_aggregation(
                    &gc_eligible_report
                        .as_leader_init_report_aggregation(aggregation_job_datastore_id, 0),
                )
                .await
                .unwrap();
                tx.put_report_aggregation(
                    &gc_ineligible_report
                        .as_leader_init_report_aggregation(aggregation_job_datastore_id, 1),
                )
                .await
                .unwrap();

                tx.put_batch_aggregation(&BatchAggregation::<0, TimeInterval, dummy::Vdaf>::new(
                    task_id,
                    gc_eligible_batch_identifier,
                    test_case.aggregation_parameter,
                    0,
                    Interval::minimal(gc_eligible_time).unwrap(),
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
                tx.put_batch_aggregation(&BatchAggregation::<0, TimeInterval, dummy::Vdaf>::new(
                    task_id,
                    gc_ineligible_batch_identifier,
                    test_case.aggregation_parameter,
                    0,
                    Interval::minimal(gc_ineligible_time).unwrap(),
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

                Ok(aggregation_job_datastore_id)
            })
        })
        .await
        .unwrap();

    test_case.aggregation_job_datastore_id = Some(aggregation_job_datastore_id);

    // Advance the clock to "enable" report expiry.
    clock.advance(report_expiry_age.to_chrono(&time_precision_const).unwrap());

    // Setup: prepare mocked HTTP response.
    let mocked_aggregation_job_creation = test_case
        .mocked_aggregation_job_creation(&AggregationJobResp {
            verify_resps: Vec::from([
                VerifyResp::new(
                    *gc_eligible_report.metadata().id(),
                    VerifyStepResult::Continue {
                        message: gc_eligible_transcript.helper_verify_transitions[0]
                            .message()
                            .unwrap()
                            .clone(),
                    },
                ),
                VerifyResp::new(
                    *gc_ineligible_report.metadata().id(),
                    VerifyStepResult::Continue {
                        message: gc_ineligible_transcript.helper_verify_transitions[0]
                            .message()
                            .unwrap()
                            .clone(),
                    },
                ),
            ]),
        })
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(1),
            &[
                (None, ReportAggregationState::Finished),
                (None, ReportAggregationState::Finished),
            ],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(gc_ineligible_transcript.leader_output_share.clone().into()),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(gc_ineligible_report.metadata().id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    mocked_aggregation_job_creation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(2),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_leader_selected_aggregation_job_init_single_step() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| task_builder.with_batch_mode(BatchMode::leader_selected()))
        .with_vdaf_rounds(1)
        .build()
        .await;
    let mocked_aggregate_failure = test_case
        .mock_server
        .mock(
            "POST",
            test_case
                .task
                .aggregation_job_creation_uri()
                .unwrap()
                .path(),
        )
        .with_status(400)
        .with_header("Content-Type", "application/problem+json")
        .with_body("{\"type\": \"urn:ietf:params:ppm:dap:error:invalidMessage\"}")
        .create_async()
        .await;

    let mocked_aggregation_job_creation = test_case
        .mocked_aggregation_job_creation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Continue {
                    message: test_case.transcript.helper_verify_transitions[0]
                        .message()
                        .unwrap()
                        .clone(),
                },
            )]),
        })
        .await;

    let error = test_case.step_driver::<LeaderSelected>().await.unwrap_err();
    assert_matches!(
        error,
        Error::Http(error_response) => {
            assert_eq!(error_response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(*error_response.dap_problem_type().unwrap(), DapProblemType::InvalidMessage);
        }
    );
    mocked_aggregate_failure.assert_async().await;

    test_case
        .step_driver_expecting_states::<LeaderSelected>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(1),
            &[(None, ReportAggregationState::Finished)],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_output_share.clone().into()),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    mocked_aggregation_job_creation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_leader_selected_aggregation_job_init_two_steps() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| task_builder.with_batch_mode(BatchMode::leader_selected()))
        .build()
        .await;

    let mocked_aggregation_job_creation = test_case
        .mocked_aggregation_job_creation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Continue {
                    message: test_case.transcript.helper_verify_transitions[0]
                        .message()
                        .unwrap()
                        .clone(),
                },
            )]),
        })
        .await;

    test_case
        .step_driver_expecting_states::<LeaderSelected>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(1),
            &[(
                None,
                ReportAggregationState::LeaderContinue {
                    continuation: test_case.transcript.leader_verify_transitions[1]
                        .continuation
                        .clone()
                        .unwrap(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;
    mocked_aggregation_job_creation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_time_interval_aggregation_job_continue() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .with_aggregation_job_test_state(Some(AggregationJobTestState::Continue))
        .build()
        .await;

    println!(
        "mocked {:?}",
        test_case
            .task
            .aggregation_job_uri(test_case.aggregation_job_dap_id, None)
            .unwrap()
            .path()
    );
    let mocked_aggregate_failure = test_case
        .mock_server
        .mock(
            "POST",
            test_case
                .task
                .aggregation_job_uri(test_case.aggregation_job_dap_id, None)
                .unwrap()
                .path(),
        )
        .with_status(500)
        .with_header("Content-Type", "application/problem+json")
        .with_body("{\"type\": \"urn:ietf:params:ppm:dap:error:unrecognizedTask\"}")
        .create_async()
        .await
        .expect_at_most(2);

    let error = test_case.step_driver::<TimeInterval>().await.unwrap_err();
    assert_matches!(
        error,
        Error::Http(error_response) => {
            assert_eq!(error_response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                *error_response.dap_problem_type().unwrap(),
                DapProblemType::UnrecognizedTask
            );
        }
    );

    let mocked_aggregation_job_continuation = test_case
        .mocked_aggregation_job_continuation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Finished,
            )]),
        })
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(2),
            &[(None, ReportAggregationState::Finished)],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_aggregate_share),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    // Verify.
    mocked_aggregate_failure.assert_async().await;
    mocked_aggregation_job_continuation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn leader_sync_leader_selected_aggregation_job_continue() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| task_builder.with_batch_mode(BatchMode::leader_selected()))
        .with_aggregation_job_test_state(Some(AggregationJobTestState::Continue))
        .build()
        .await;

    let mocked_aggregate_failure = test_case
        .mock_server
        .mock(
            "POST",
            test_case
                .task
                .aggregation_job_uri(test_case.aggregation_job_dap_id, None)
                .unwrap()
                .path(),
        )
        .with_status(500)
        .with_header("Content-Type", "application/problem+json")
        .with_body("{\"type\": \"urn:ietf:params:ppm:dap:error:unrecognizedTask\"}")
        .create_async()
        .await
        .expect_at_most(2);

    let error = test_case.step_driver::<LeaderSelected>().await.unwrap_err();
    assert_matches!(
        error,
        Error::Http(error_response) => {
            assert_eq!(error_response.status(), StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(
                *error_response.dap_problem_type().unwrap(),
                DapProblemType::UnrecognizedTask
            );
        }
    );

    let mocked_aggregation_job_continuation = test_case
        .mocked_aggregation_job_continuation(&AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *test_case.report_metadata.id(),
                VerifyStepResult::Finished,
            )]),
        })
        .await;
    test_case
        .step_driver_expecting_states::<LeaderSelected>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(2),
            &[(None, ReportAggregationState::Finished)],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_aggregate_share),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    // Verify.
    mocked_aggregate_failure.assert_async().await;
    mocked_aggregation_job_continuation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_init_to_pending() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .with_vdaf_rounds(1)
        .build()
        .await;

    let mocked_aggregation_job_init_request = test_case
        .mock_server
        .mock(
            "POST",
            test_case
                .task
                .aggregation_job_creation_uri()
                .unwrap()
                .path(),
        )
        .match_authentication_token(test_case.task.aggregator_auth_token().unwrap())
        .match_header(
            CONTENT_TYPE.as_str(),
            AggregationJobInitializeReq::MEDIA_TYPE,
        )
        .match_body(test_case.aggregation_job_init_req.get_encoded().unwrap())
        .with_status(200)
        .with_aggregation_job_location(
            *test_case.task.id(),
            test_case.aggregation_job_dap_id,
            AggregationJobStep::from(0),
        )
        .create_async()
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(0),
            &[(
                None,
                ReportAggregationState::LeaderPollInit {
                    verify_state: test_case.transcript.leader_verify_transitions[0]
                        .verify_state()
                        .clone(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_aggregation_job_init_request.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_init_to_pending_two_step() {
    let mut test_case = AggregationJobDriverTestCase::new().await;

    let mocked_aggregation_job_init_request = test_case
        .mock_server
        .mock(
            "POST",
            test_case
                .task
                .aggregation_job_creation_uri()
                .unwrap()
                .path(),
        )
        .match_authentication_token(test_case.task.aggregator_auth_token().unwrap())
        .match_header(
            CONTENT_TYPE.as_str(),
            AggregationJobInitializeReq::MEDIA_TYPE,
        )
        .match_body(test_case.aggregation_job_init_req.get_encoded().unwrap())
        .with_status(200)
        .with_aggregation_job_location(
            *test_case.task.id(),
            test_case.aggregation_job_dap_id,
            AggregationJobStep::from(0),
        )
        .create_async()
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(0),
            &[(
                None,
                ReportAggregationState::LeaderPollInit {
                    verify_state: test_case.transcript.leader_verify_transitions[0]
                        .verify_state()
                        .clone(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_aggregation_job_init_request.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_continue_to_pending() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_aggregation_job_test_state(Some(AggregationJobTestState::Continue))
        .build()
        .await;

    let mocked_continuation = test_case.mocked_aggregation_job_continuation_async().await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(1),
            &[(
                None,
                ReportAggregationState::LeaderPollContinue {
                    continuation: test_case.transcript.leader_verify_transitions[1]
                        .continuation
                        .clone()
                        .unwrap(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_continuation.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_init_poll_to_pending() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_vdaf_rounds(1)
        .with_aggregation_job_test_state(Some(AggregationJobTestState::PollInit))
        .build()
        .await;

    let mocked_poll = test_case.mocked_aggregation_job_poll(None, 0).await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(0),
            &[(
                None,
                ReportAggregationState::LeaderPollInit {
                    verify_state: *test_case.transcript.leader_verify_transitions[0].verify_state(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_poll.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_init_poll_to_pending_two_step() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_aggregation_job_test_state(Some(AggregationJobTestState::PollInit))
        .build()
        .await;

    let mocked_poll = test_case.mocked_aggregation_job_poll(None, 0).await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(0),
            &[(
                None,
                ReportAggregationState::LeaderPollInit {
                    verify_state: *test_case.transcript.leader_verify_transitions[0].verify_state(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_poll.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_init_poll_to_finished() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_vdaf_rounds(1)
        .with_aggregation_job_test_state(Some(AggregationJobTestState::PollInit))
        .build()
        .await;

    let mocked_poll = test_case
        .mocked_aggregation_job_poll(
            Some(&AggregationJobResp {
                verify_resps: Vec::from([VerifyResp::new(
                    *test_case.report_metadata.id(),
                    VerifyStepResult::Continue {
                        message: test_case.transcript.helper_verify_transitions[0]
                            .message()
                            .unwrap()
                            .clone(),
                    },
                )]),
            }),
            0,
        )
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(1),
            &[(None, ReportAggregationState::Finished)],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_output_share.into()),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    mocked_poll.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_init_poll_to_continue() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_aggregation_job_test_state(Some(AggregationJobTestState::PollInit))
        .build()
        .await;

    let mocked_poll = test_case
        .mocked_aggregation_job_poll(
            Some(&AggregationJobResp {
                verify_resps: Vec::from([VerifyResp::new(
                    *test_case.report_metadata.id(),
                    VerifyStepResult::Continue {
                        message: test_case.transcript.helper_verify_transitions[0]
                            .message()
                            .unwrap()
                            .clone(),
                    },
                )]),
            }),
            0,
        )
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(1),
            &[(
                None,
                ReportAggregationState::LeaderContinue {
                    continuation: test_case.transcript.leader_verify_transitions[1]
                        .continuation
                        .clone()
                        .unwrap(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_poll.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_continue_poll_to_pending() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_aggregation_job_test_state(Some(AggregationJobTestState::PollContinue))
        .build()
        .await;

    let mocked_poll = test_case.mocked_aggregation_job_poll(None, 1).await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Active {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(1),
            &[(
                None,
                ReportAggregationState::LeaderPollContinue {
                    continuation: test_case.transcript.leader_verify_transitions[1]
                        .continuation
                        .clone()
                        .unwrap(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    mocked_poll.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn leader_async_aggregation_job_continue_poll_to_finished() {
    let mut test_case = AggregationJobDriverTestCase::builder()
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .with_aggregation_job_test_state(Some(AggregationJobTestState::PollContinue))
        .build()
        .await;

    let mocked_poll = test_case
        .mocked_aggregation_job_poll(
            Some(&AggregationJobResp {
                verify_resps: Vec::from([VerifyResp::new(
                    *test_case.report_metadata.id(),
                    VerifyStepResult::Finished,
                )]),
            }),
            1,
        )
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(2),
            &[(None, ReportAggregationState::Finished)],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.leader_aggregate_share),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    mocked_poll.assert_async().await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn helper_async_init_processing_to_finished() {
    let test_case = AggregationJobDriverTestCase::builder()
        .with_role(Role::Helper)
        .with_vdaf_rounds(1)
        .with_aggregation_job_test_state(Some(AggregationJobTestState::HelperInitProcessing))
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(0),
            &[(
                Some(VerifyResp::new(
                    *test_case.report_metadata.id(),
                    VerifyStepResult::Continue {
                        message: test_case.transcript.helper_verify_transitions[0]
                            .message()
                            .unwrap()
                            .clone(),
                    },
                )),
                ReportAggregationState::Finished,
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.helper_aggregate_share),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn helper_async_init_processing_to_continue() {
    let test_case = AggregationJobDriverTestCase::builder()
        .with_role(Role::Helper)
        .with_aggregation_job_test_state(Some(AggregationJobTestState::HelperInitProcessing))
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::AwaitingRequest {
                helper_aggregation_job_id: test_case.aggregation_job_dap_id,
            },
            AggregationJobStep::from(0),
            &[(
                Some(VerifyResp::new(
                    *test_case.report_metadata.id(),
                    VerifyStepResult::Continue {
                        message: test_case.transcript.helper_verify_transitions[0]
                            .message()
                            .unwrap()
                            .clone(),
                    },
                )),
                ReportAggregationState::HelperContinue {
                    verify_state: *test_case.transcript.helper_verify_transitions[0].verify_state(),
                },
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 0,
            }],
        )
        .await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default(),
    )
    .await;
}

#[tokio::test]
async fn helper_async_continue_processing_to_finished() {
    let test_case = AggregationJobDriverTestCase::builder()
        .with_role(Role::Helper)
        .with_aggregation_job_test_state(Some(AggregationJobTestState::HelperContinueProcessing))
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    test_case
        .step_driver_expecting_states::<TimeInterval>(
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(test_case.aggregation_job_dap_id),
            },
            AggregationJobStep::from(1),
            &[(
                Some(VerifyResp::new(
                    *test_case.report_metadata.id(),
                    VerifyStepResult::Finished,
                )),
                ReportAggregationState::Finished,
            )],
            &[BatchAggregationState::Aggregating {
                aggregate_share: Some(test_case.transcript.helper_aggregate_share),
                report_count: 1,
                checksum: ReportIdChecksum::for_report_id(test_case.report_metadata.id()),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            }],
        )
        .await;

    assert_task_aggregation_counter(
        &test_case.datastore,
        *test_case.task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

/*
struct CancelAggregationJobTestCase {
    task: AggregatorTask,
    vdaf: Arc<Prio3Count>,
    aggregation_job: AggregationJob<VERIFY_KEY_LENGTH_PRIO3, TimeInterval, Prio3Count>,
    batch_identifier: Interval,
    report_aggregation: ReportAggregation<VERIFY_KEY_LENGTH_PRIO3, Prio3Count>,
    _ephemeral_datastore: EphemeralDatastore,
    datastore: Arc<Datastore>,
    lease: Lease<AcquiredAggregationJob>,
    mock_helper: ServerGuard,
}

async fn setup_cancel_aggregation_job_test() -> CancelAggregationJobTestCase {
    // Setup: insert a client report and add it to a new aggregation job.
    install_test_trace_subscriber();
    initialize_rustls();
    let clock = MockClock::default();
    let ephemeral_datastore = ephemeral_datastore().await;
    let datastore = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);
    datastore.put_hpke_key().await.unwrap();
    let vdaf = Arc::new(Prio3::new_count(2).unwrap());
    let mock_helper = mockito::Server::new_async().await;

    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Prio3Count,
    )
    .with_helper_aggregator_endpoint(mock_helper.url().parse().unwrap())
    .build()
    .leader_view()
    .unwrap();
    let time = clock.now().to_time(task.time_precision());
    let batch_identifier = TimeInterval::to_batch_identifier(&(), &time).unwrap();
    let report_metadata = ReportMetadata::new(random(), time, Vec::new());
    let verify_key: VerifyKey<VERIFY_KEY_LENGTH_PRIO3> = task.vdaf_verify_key().unwrap();

    let transcript = run_vdaf(
        vdaf.as_ref(),
        task.id(),
        verify_key.as_bytes(),
        &(),
        report_metadata.id(),
        &false,
    );

    let helper_hpke_keypair = HpkeKeypair::test();
    let report = LeaderStoredReport::generate(
        *task.id(),
        task.task_configuration(),
        report_metadata,
        helper_hpke_keypair.config(),
        Vec::new(),
        &transcript,
    );
    let aggregation_job_id = random();

    let aggregation_job = UnwrittenAggregationJob::new(
        *task.id(),
        (),
        (),
        Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
        AggregationJobState::Active {
            helper_aggregation_job_id: aggregation_job_id,
        },
        AggregationJobStep::from(0),
    );

    let (aggregation_job, report_aggregation, lease) = datastore
        .run_unnamed_tx(|tx| {
            let (task, report, aggregation_job) =
                (task.clone(), report.clone(), aggregation_job.clone());
            Box::pin(async move {
                tx.put_aggregator_task(&task).await.unwrap();
                tx.put_client_report(&report).await.unwrap();
                tx.scrub_client_report(report.task_id(), report.metadata().id())
                    .await
                    .unwrap();
                let aggregation_job_datastore_id =
                    tx.put_aggregation_job(&aggregation_job).await.unwrap();
                let report_aggregation =
                    report.as_leader_init_report_aggregation(aggregation_job_datastore_id, 0);

                tx.put_report_aggregation(&report_aggregation)
                    .await
                    .unwrap();

                tx.put_batch_aggregation(&BatchAggregation::<
                    VERIFY_KEY_LENGTH_PRIO3,
                    TimeInterval,
                    Prio3Count,
                >::new(
                    *task.id(),
                    batch_identifier,
                    (),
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

                let aggregation_job = tx
                    .get_aggregation_job(task.id(), aggregation_job_datastore_id)
                    .await
                    .unwrap()
                    .unwrap();

                let lease = tx
                    .acquire_incomplete_aggregation_jobs(&StdDuration::from_secs(60), 1)
                    .await
                    .unwrap()
                    .remove(0);

                Ok((aggregation_job, report_aggregation, lease))
            })
        })
        .await
        .unwrap();
    assert_eq!(lease.leased().task_id(), task.id());
    assert_eq!(
        lease.leased().aggregation_job_datastore_id(),
        aggregation_job.datastore_id(),
    );

    CancelAggregationJobTestCase {
        task,
        vdaf,
        batch_identifier,
        aggregation_job,
        report_aggregation,
        _ephemeral_datastore: ephemeral_datastore,
        datastore,
        lease,
        mock_helper,
    }
}

#[tokio::test]
async fn cancel_aggregation_job() {
    let mut test_case = setup_cancel_aggregation_job_test().await;

    // Run: create an aggregation job driver & cancel the aggregation job. Mock the helper to
    // verify that we instruct it to delete the aggregation job.
    // https://datatracker.ietf.org/doc/html/draft-ietf-ppm-dap-09#section-4.5.2.2-20
    let mocked_aggregation_job_delete = test_case
        .mock_helper
        .mock(
            "DELETE",
            test_case
                .task
                .aggregation_job_uri(*test_case.aggregation_job.dap_id().unwrap(), None)
                .unwrap()
                .path(),
        )
        .with_status(204)
        .create_async()
        .await;

    let aggregation_job_driver = AggregationJobDriver::new(
        reqwest::Client::builder().build().unwrap(),
        LimitedRetryer::new(0),
        &noop_meter(),
        BATCH_AGGREGATION_SHARD_COUNT,
        TASK_AGGREGATION_COUNTER_SHARD_COUNT,
        HpkeKeypairCache::DEFAULT_REFRESH_INTERVAL,
        DEFAULT_ASYNC_POLL_INTERVAL,
    );
    aggregation_job_driver
        .abandon_aggregation_job(Arc::clone(&test_case.datastore), test_case.lease)
        .await
        .unwrap();

    mocked_aggregation_job_delete.assert_async().await;

    // Verify: check that the datastore state is updated as expected (the aggregation job is
    // abandoned, the report aggregation is untouched) and sanity-check that the job can no
    // longer be acquired.
    let want_aggregation_job =
        test_case
            .aggregation_job
            .with_state(AggregationJobState::Abandoned {
                helper_aggregation_job_id: test_case.aggregation_job.dap_id().copied(),
            });

    let want_batch_aggregations = Vec::from([BatchAggregation::new(
        *test_case.task.id(),
        test_case.batch_identifier,
        (),
        0,
        Interval::minimal(*test_case.report_aggregation.time()).unwrap(),
        BatchAggregationState::Aggregating {
            aggregate_share: None,
            report_count: 0,
            checksum: ReportIdChecksum::default(),
            aggregation_jobs_created: 1,
            aggregation_jobs_terminated: 1,
        },
    )]);

    let (got_aggregation_job, got_report_aggregation, got_batch_aggs, got_leases) = test_case
        .datastore
        .run_unnamed_tx(|tx| {
            let (vdaf, task, report_id, aggregation_job) = (
                Arc::clone(&test_case.vdaf),
                test_case.task.clone(),
                *test_case.report_aggregation.report_id(),
                want_aggregation_job.clone(),
            );
            Box::pin(async move {
                let aggregation_job = tx
                    .get_aggregation_job::<VERIFY_KEY_LENGTH_PRIO3, TimeInterval, Prio3Count>(
                        task.id(),
                        aggregation_job.id(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let report_aggregation = tx
                    .get_report_aggregation_by_report_id(
                        vdaf.as_ref(),
                        &Role::Leader,
                        task.id(),
                        aggregation_job.id(),
                        &report_id,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let batch_aggregations = merge_batch_aggregations_by_batch(
                    tx.get_batch_aggregations_for_task::<
                        VERIFY_KEY_LENGTH_PRIO3,
                        TimeInterval,
                        Prio3Count,
                    >(&vdaf, task.id())
                        .await
                        .unwrap(),
                );
                let leases = tx
                    .acquire_incomplete_aggregation_jobs(&StdDuration::from_secs(60), 1)
                    .await
                    .unwrap();
                Ok((
                    aggregation_job,
                    report_aggregation,
                    batch_aggregations,
                    leases,
                ))
            })
        })
        .await
        .unwrap();
    assert_eq!(want_aggregation_job, got_aggregation_job);
    assert_eq!(test_case.report_aggregation, got_report_aggregation);
    assert_eq!(want_batch_aggregations, got_batch_aggs);
    assert!(got_leases.is_empty());
}

#[tokio::test]
async fn cancel_aggregation_job_helper_aggregation_job_deletion_fails() {
    let mut test_case = setup_cancel_aggregation_job_test().await;

    // DAP does not require that aggregation jobs be deletable and having the leader delete
    // aggregation jobs in the helper on abandonment is merely a SHOULD.
    // https://datatracker.ietf.org/doc/html/draft-ietf-ppm-dap-09#section-4.5.2.2-20
    // Mock the helper response so that it fails to respond to the delete request. This should
    // not cause the leader to fail.
    let mocked_aggregation_job_delete = test_case
        .mock_helper
        .mock(
            "DELETE",
            test_case
                .task
                .aggregation_job_uri(*test_case.aggregation_job.dap_id().unwrap(), None)
                .unwrap()
                .path(),
        )
        .with_status(400)
        .create_async()
        .await;

    let aggregation_job_driver = AggregationJobDriver::new(
        reqwest::Client::builder().build().unwrap(),
        LimitedRetryer::new(0),
        &noop_meter(),
        BATCH_AGGREGATION_SHARD_COUNT,
        TASK_AGGREGATION_COUNTER_SHARD_COUNT,
        HpkeKeypairCache::DEFAULT_REFRESH_INTERVAL,
        DEFAULT_ASYNC_POLL_INTERVAL,
    );
    aggregation_job_driver
        .abandon_aggregation_job(Arc::clone(&test_case.datastore), test_case.lease)
        .await
        .unwrap();

    mocked_aggregation_job_delete.assert_async().await;
}

#[tokio::test]
async fn abandon_failing_aggregation_job_with_retryable_error() {
    install_test_trace_subscriber();
    initialize_rustls();
    let mut server = mockito::Server::new_async().await;
    let clock = MockClock::default();
    let mut runtime_manager = TestRuntimeManager::new();
    let ephemeral_datastore = ephemeral_datastore().await;
    let ds = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);
    ds.put_hpke_key().await.unwrap();
    let stopper = Stopper::new();

    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Prio3Count,
    )
    .with_helper_aggregator_endpoint(server.url().parse().unwrap())
    .build();
    let leader_task = task.leader_view().unwrap();
    let agg_auth_token = task.aggregator_auth_token();
    let verify_key: VerifyKey<VERIFY_KEY_LENGTH_PRIO3> = task.vdaf_verify_key().unwrap();

    let helper_hpke_keypair = HpkeKeypair::test();

    let vdaf = Prio3::new_count(2).unwrap();
    let time = clock.now().to_time(task.time_precision());
    let batch_identifier = TimeInterval::to_batch_identifier(&(), &time).unwrap();
    let report_metadata = ReportMetadata::new(random(), time, Vec::new());
    let transcript = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &(),
        report_metadata.id(),
        &false,
    );
    let report = LeaderStoredReport::generate(
        *task.id(),
        task.task_configuration(),
        report_metadata,
        helper_hpke_keypair.config(),
        Vec::new(),
        &transcript,
    );

    // Set up fixtures in the database.
    let aggregation_job_datastore_id = ds
        .run_unnamed_tx(|tx| {
            let task = leader_task.clone();
            let report = report.clone();
            Box::pin(async move {
                tx.put_aggregator_task(&task).await.unwrap();

                tx.put_client_report(&report).await.unwrap();
                tx.scrub_client_report(report.task_id(), report.metadata().id())
                    .await
                    .unwrap();

                let aggregation_job_datastore_id = tx
                    .put_aggregation_job(&UnwrittenAggregationJob::new(
                        *task.id(),
                        (),
                        (),
                        Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                        AggregationJobState::LeaderInit,
                        AggregationJobStep::from(0),
                    ))
                    .await
                    .unwrap();

                tx.put_report_aggregation(
                    &report.as_leader_init_report_aggregation(aggregation_job_datastore_id, 0),
                )
                .await
                .unwrap();

                tx.put_batch_aggregation(&BatchAggregation::<
                    VERIFY_KEY_LENGTH_PRIO3,
                    TimeInterval,
                    Prio3Count,
                >::new(
                    *task.id(),
                    batch_identifier,
                    (),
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

                Ok(aggregation_job_datastore_id)
            })
        })
        .await
        .unwrap();

    // Set up the aggregation job driver.
    let aggregation_job_driver = Arc::new(AggregationJobDriver::new(
        reqwest::Client::new(),
        LimitedRetryer::new(0),
        &noop_meter(),
        BATCH_AGGREGATION_SHARD_COUNT,
        TASK_AGGREGATION_COUNTER_SHARD_COUNT,
        HpkeKeypairCache::DEFAULT_REFRESH_INTERVAL,
        DEFAULT_ASYNC_POLL_INTERVAL,
    ));
    let job_driver = Arc::new(
        JobDriver::new(
            Arc::new(clock.clone()),
            runtime_manager.with_label("stepper"),
            noop_meter(),
            stopper.clone(),
            StdDuration::from_secs(1),
            10,
            StdDuration::from_secs(60),
            aggregation_job_driver.make_incomplete_job_acquirer_callback(
                Arc::clone(&ds),
                StdDuration::from_secs(600),
            ),
            aggregation_job_driver.make_job_stepper_callback(Arc::clone(&ds), 3),
        )
        .unwrap(),
    );

    // Set up three error responses from our mock helper. These will cause errors in the
    // leader, because the response body is empty and cannot be decoded.
    let failure_mock = server
        .mock("POST", task.aggregation_job_creation_uri().unwrap().path())
        .match_authentication_token(agg_auth_token)
        .match_header(
            CONTENT_TYPE.as_str(),
            AggregationJobInitializeReq::MEDIA_TYPE,
        )
        .with_status(500)
        .expect(3)
        .create_async()
        .await;
    // Set up an extra response that should never be used, to make sure the job driver doesn't
    // make more requests than we expect. If there were no remaining mocks, mockito would have
    // respond with a fallback error response instead.
    let no_more_requests_mock = server
        .mock("POST", task.aggregation_job_creation_uri().unwrap().path())
        .match_authentication_token(agg_auth_token)
        .match_header(
            CONTENT_TYPE.as_str(),
            AggregationJobInitializeReq::MEDIA_TYPE,
        )
        .with_status(500)
        .expect(1)
        .create_async()
        .await;

    // Start up the job driver.
    let task_handle = runtime_manager.with_label("driver").spawn(job_driver.run());

    // Run the job driver until we try to step the collection job four times. The first three
    // attempts make network requests and fail, while the fourth attempt just marks the job
    // as abandoned.
    for i in 1..=4 {
        // Wait for the next task to be spawned and to complete.
        runtime_manager.wait_for_completed_tasks("stepper", i).await;
        // Advance the clock by the lease duration, so that the job driver can pick up the job
        // and try again.
        clock.advance(TimeDelta::seconds(600));
    }
    stopper.stop();
    task_handle.await.unwrap();

    // Check that the job driver made the HTTP requests we expected.
    failure_mock.assert_async().await;
    assert!(!no_more_requests_mock.matched_async().await);

    // Confirm in the database that the job was abandoned.
    let (got_aggregation_job, got_batch_aggregations) = ds
        .run_unnamed_tx(|tx| {
            let vdaf = vdaf.clone();
            let task = task.clone();

            Box::pin(async move {
                let got_aggregation_job = tx
                    .get_aggregation_job(task.id(), aggregation_job_datastore_id)
                    .await
                    .unwrap()
                    .unwrap();
                let got_batch_aggregations = merge_batch_aggregations_by_batch(
                    tx.get_batch_aggregations_for_task::<
                        VERIFY_KEY_LENGTH_PRIO3,
                        TimeInterval,
                        Prio3Count,
                    >(&vdaf, task.id())
                        .await
                        .unwrap(),
                );

                Ok((got_aggregation_job, got_batch_aggregations))
            })
        })
        .await
        .unwrap();
    assert_eq!(
        got_aggregation_job,
        AggregationJob::<VERIFY_KEY_LENGTH_PRIO3, TimeInterval, Prio3Count>::new(
            aggregation_job_datastore_id,
            *task.id(),
            (),
            (),
            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
            AggregationJobState::Abandoned {
                helper_aggregation_job_id: None
            },
            AggregationJobStep::from(0),
        ),
    );
    assert_eq!(
        got_batch_aggregations,
        Vec::from([BatchAggregation::new(
            *task.id(),
            batch_identifier,
            (),
            0,
            Interval::minimal(time).unwrap(),
            BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            },
        )]),
    );
}

#[tokio::test]
async fn abandon_failing_aggregation_job_with_fatal_error() {
    install_test_trace_subscriber();
    initialize_rustls();
    let mut server = mockito::Server::new_async().await;
    let clock = MockClock::default();
    let mut runtime_manager = TestRuntimeManager::new();
    let ephemeral_datastore = ephemeral_datastore().await;
    let ds = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);
    ds.put_hpke_key().await.unwrap();
    let stopper = Stopper::new();

    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Prio3Count,
    )
    .with_helper_aggregator_endpoint(server.url().parse().unwrap())
    .build();
    let leader_task = task.leader_view().unwrap();
    let agg_auth_token = task.aggregator_auth_token();
    let verify_key: VerifyKey<VERIFY_KEY_LENGTH_PRIO3> = task.vdaf_verify_key().unwrap();

    let helper_hpke_keypair = HpkeKeypair::test();

    let vdaf = Prio3::new_count(2).unwrap();
    let time = clock.now().to_time(task.time_precision());
    let batch_identifier = TimeInterval::to_batch_identifier(&(), &time).unwrap();
    let report_metadata = ReportMetadata::new(random(), time, Vec::new());
    let transcript = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &(),
        report_metadata.id(),
        &false,
    );
    let report = LeaderStoredReport::generate(
        *task.id(),
        task.task_configuration(),
        report_metadata,
        helper_hpke_keypair.config(),
        Vec::new(),
        &transcript,
    );

    // Set up fixtures in the database.
    let aggregation_job_datastore_id = ds
        .run_unnamed_tx(|tx| {
            let task = leader_task.clone();
            let report = report.clone();
            Box::pin(async move {
                tx.put_aggregator_task(&task).await.unwrap();

                tx.put_client_report(&report).await.unwrap();
                tx.scrub_client_report(report.task_id(), report.metadata().id())
                    .await
                    .unwrap();

                let aggregation_job_datastore_id = tx
                    .put_aggregation_job(&UnwrittenAggregationJob::new(
                        *task.id(),
                        (),
                        (),
                        Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                        AggregationJobState::LeaderInit,
                        AggregationJobStep::from(0),
                    ))
                    .await
                    .unwrap();

                tx.put_report_aggregation(
                    &report.as_leader_init_report_aggregation(aggregation_job_datastore_id, 0),
                )
                .await
                .unwrap();

                tx.put_batch_aggregation(&BatchAggregation::<
                    VERIFY_KEY_LENGTH_PRIO3,
                    TimeInterval,
                    Prio3Count,
                >::new(
                    *task.id(),
                    batch_identifier,
                    (),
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

                Ok(aggregation_job_datastore_id)
            })
        })
        .await
        .unwrap();

    // Set up the aggregation job driver.
    let aggregation_job_driver = Arc::new(AggregationJobDriver::new(
        reqwest::Client::new(),
        LimitedRetryer::new(0),
        &noop_meter(),
        BATCH_AGGREGATION_SHARD_COUNT,
        TASK_AGGREGATION_COUNTER_SHARD_COUNT,
        HpkeKeypairCache::DEFAULT_REFRESH_INTERVAL,
        DEFAULT_ASYNC_POLL_INTERVAL,
    ));
    let job_driver = Arc::new(
        JobDriver::new(
            Arc::new(clock.clone()),
            runtime_manager.with_label("stepper"),
            noop_meter(),
            stopper.clone(),
            StdDuration::from_secs(1),
            10,
            StdDuration::from_secs(60),
            aggregation_job_driver.make_incomplete_job_acquirer_callback(
                Arc::clone(&ds),
                StdDuration::from_secs(600),
            ),
            aggregation_job_driver.make_job_stepper_callback(Arc::clone(&ds), 3),
        )
        .unwrap(),
    );

    // Set up one fatal error response from our mock helper. These will cause errors in the
    // leader, because the response body is empty and cannot be decoded.
    let failure_mock = server
        .mock("POST", task.aggregation_job_creation_uri().unwrap().path())
        .match_authentication_token(agg_auth_token)
        .match_header(
            CONTENT_TYPE.as_str(),
            AggregationJobInitializeReq::MEDIA_TYPE,
        )
        .with_status(404)
        .expect(1)
        .create_async()
        .await;
    // Set up an extra response that should never be used, to make sure the job driver doesn't
    // make more requests than we expect. If there were no remaining mocks, mockito would have
    // respond with a fallback error response instead.
    let no_more_requests_mock = server
        .mock("POST", task.aggregation_job_creation_uri().unwrap().path())
        .match_authentication_token(agg_auth_token)
        .match_header(
            CONTENT_TYPE.as_str(),
            AggregationJobInitializeReq::MEDIA_TYPE,
        )
        .with_status(500)
        .expect(1)
        .create_async()
        .await;

    // Start up the job driver.
    let task_handle = runtime_manager.with_label("driver").spawn(job_driver.run());
    // Wait for the next task to be spawned and to complete.
    runtime_manager.wait_for_completed_tasks("stepper", 1).await;
    // Advance the clock by the lease duration, so that the job driver can pick up the job
    // and try again.
    clock.advance(TimeDelta::seconds(600));
    stopper.stop();
    task_handle.await.unwrap();

    // Check that the job driver made the HTTP requests we expected.
    failure_mock.assert_async().await;
    assert!(!no_more_requests_mock.matched_async().await);

    // Confirm in the database that the job was abandoned.
    let (got_aggregation_job, got_batch_aggregations) = ds
        .run_unnamed_tx(|tx| {
            let vdaf = vdaf.clone();
            let task = task.clone();

            Box::pin(async move {
                let got_aggregation_job = tx
                    .get_aggregation_job(task.id(), aggregation_job_datastore_id)
                    .await
                    .unwrap()
                    .unwrap();
                let got_batch_aggregations = merge_batch_aggregations_by_batch(
                    tx.get_batch_aggregations_for_task::<
                        VERIFY_KEY_LENGTH_PRIO3,
                        TimeInterval,
                        Prio3Count,
                    >(&vdaf, task.id())
                        .await
                        .unwrap(),
                );

                Ok((got_aggregation_job, got_batch_aggregations))
            })
        })
        .await
        .unwrap();
    assert_eq!(
        got_aggregation_job,
        AggregationJob::<VERIFY_KEY_LENGTH_PRIO3, TimeInterval, Prio3Count>::new(
            aggregation_job_datastore_id,
            *task.id(),
            (),
            (),
            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
            AggregationJobState::Abandoned {
                helper_aggregation_job_id: None
            },
            AggregationJobStep::from(0),
        ),
    );
    assert_eq!(
        got_batch_aggregations,
        Vec::from([BatchAggregation::new(
            *task.id(),
            batch_identifier,
            (),
            0,
            Interval::minimal(time).unwrap(),
            BatchAggregationState::Aggregating {
                aggregate_share: None,
                report_count: 0,
                checksum: ReportIdChecksum::default(),
                aggregation_jobs_created: 1,
                aggregation_jobs_terminated: 1,
            },
        )]),
    );
}

*/
