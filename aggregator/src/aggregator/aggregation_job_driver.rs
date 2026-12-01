use std::{
    collections::HashSet,
    panic,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use backon::BackoffBuilder;
use bytes::Bytes;
use educe::Educe;
use futures::future::BoxFuture;
use http::{HeaderValue, header::RETRY_AFTER};
use janus_aggregator_core::{
    AsyncAggregator,
    datastore::{
        self, Datastore,
        models::{
            AcquiredAggregationJob, AggregationJob, AggregationJobState, Lease, ReportAggregation,
            ReportAggregationState,
        },
        task_counters::TaskAggregationCounter,
    },
    http_server::TIME_HISTOGRAM_BOUNDARIES,
    task::{self, AggregatorTask},
};
use janus_core::{
    http::check_content_type,
    retries::{
        HeaderMapExt, HttpResponse, is_retryable_http_client_error, is_retryable_http_status,
    },
    time::{Clock, DateTimeExt},
    vdaf::vdaf_application_context,
    vdaf_dispatch,
};
use janus_messages::{
    AggregationJobContinueReq, AggregationJobId, AggregationJobInitializeReq, AggregationJobResp,
    AggregationJobStep, MediaType, ReportError, ReportMetadata, ReportShare, Role, TaskId,
    VerifyContinue, VerifyInit, VerifyResp, VerifyStepResult,
    batch_mode::{LeaderSelected, TimeInterval},
    extensions_are_strictly_increasing,
};
use opentelemetry::{
    KeyValue,
    metrics::{Counter, Histogram, Meter},
};
use prio::{
    codec::{Decode, Encode},
    topology::ping_pong::{Continued, PingPongState, PingPongTopology},
};
use rayon::iter::{IndexedParallelIterator as _, IntoParallelIterator as _, ParallelIterator as _};
use reqwest::Method;
use retry_after::RetryAfter;
use tokio::{
    join,
    sync::{Mutex, mpsc},
    try_join,
};
use tracing::{Span, debug, error, info, info_span, trace_span, warn};

use crate::{
    aggregator::{
        Error, RequestBody, aggregate_step_failure_counter,
        aggregation_job_continue::{AggregateContinueMetrics, compute_helper_aggregate_continue},
        aggregation_job_init::{AggregateInitMetrics, compute_helper_aggregate_init},
        aggregation_job_writer::{
            AggregationJobWriter, AggregationJobWriterMetrics, UpdateWrite,
            WritableReportAggregation,
        },
        batch_mode::CollectableBatchMode,
        error::handle_ping_pong_error,
        http_handlers::{AGGREGATION_JOB_CREATION_ROUTE, AGGREGATION_JOB_ROUTE},
        report_aggregation_success_counter, send_request_to_helper, write_task_aggregation_counter,
    },
    cache::HpkeKeypairCache,
    metrics::{
        aggregate_step_failure_types::{
            CONTINUE_MISMATCH, DUPLICATE_EXTENSION, FINISH_MISMATCH, HELPER_STEP_FAILURE,
            PUBLIC_SHARE_ENCODE_FAILURE, UNSORTED_EXTENSION,
        },
        aggregated_report_share_dimension_histogram, early_report_clock_skew_histogram,
        keypair_use_counter, past_report_clock_skew_histogram,
    },
};

#[cfg(feature = "test-util")]
pub mod test_case;
#[cfg(test)]
mod tests;

#[derive(Educe)]
#[educe(Debug)]
pub struct AggregationJobDriver<B> {
    // Configuration.
    batch_aggregation_shard_count: u64,
    task_counter_shard_count: u64,
    hpke_configs_refresh_interval: Duration,
    default_async_poll_interval: Duration,

    // Dependencies.
    http_client: reqwest::Client,
    backoff: B,

    #[educe(Debug(ignore))]
    aggregation_success_counter: Counter<u64>,
    #[educe(Debug(ignore))]
    aggregate_step_failure_counter: Counter<u64>,
    #[educe(Debug(ignore))]
    aggregated_report_share_dimension_histogram: Histogram<u64>,
    #[educe(Debug(ignore))]
    job_cancel_counter: Counter<u64>,
    #[educe(Debug(ignore))]
    job_retry_counter: Counter<u64>,
    #[educe(Debug(ignore))]
    http_request_duration_histogram: Histogram<f64>,
    #[educe(Debug(ignore))]
    early_report_clock_skew_histogram: Histogram<u64>,
    #[educe(Debug(ignore))]
    past_report_clock_skew_histogram: Histogram<u64>,
    #[educe(Debug(ignore))]
    keypair_use_counter: Counter<u64>,
}

impl<R> AggregationJobDriver<R>
where
    R: BackoffBuilder + Copy + 'static,
{
    pub fn new(
        http_client: reqwest::Client,
        backoff: R,
        meter: &Meter,
        batch_aggregation_shard_count: u64,
        task_counter_shard_count: u64,
        hpke_configs_refresh_interval: Duration,
        default_async_poll_interval: Duration,
    ) -> Self {
        let aggregation_success_counter = report_aggregation_success_counter(meter);
        let aggregate_step_failure_counter = aggregate_step_failure_counter(meter);
        let aggregated_report_share_dimension_histogram =
            aggregated_report_share_dimension_histogram(meter);

        let job_cancel_counter = meter
            .u64_counter("janus_job_cancellations")
            .with_description("Count of cancelled jobs.")
            .with_unit("{job}")
            .build();
        job_cancel_counter.add(0, &[]);

        let job_retry_counter = meter
            .u64_counter("janus_job_retries")
            .with_description("Count of retried job steps.")
            .with_unit("{step}")
            .build();
        job_retry_counter.add(0, &[]);

        let http_request_duration_histogram = meter
            .f64_histogram("janus_http_request_duration")
            .with_description(
                "The amount of time elapsed while making an HTTP request to a helper.",
            )
            .with_unit("s")
            .with_boundaries(TIME_HISTOGRAM_BOUNDARIES.to_vec())
            .build();

        let early_report_clock_skew_histogram = early_report_clock_skew_histogram(meter);
        let past_report_clock_skew_histogram = past_report_clock_skew_histogram(meter);
        let keypair_use_counter = keypair_use_counter(meter);

        Self {
            batch_aggregation_shard_count,
            task_counter_shard_count,
            hpke_configs_refresh_interval,
            default_async_poll_interval,
            http_client,
            backoff,
            aggregation_success_counter,
            aggregate_step_failure_counter,
            aggregated_report_share_dimension_histogram,
            job_cancel_counter,
            job_retry_counter,
            http_request_duration_histogram,
            early_report_clock_skew_histogram,
            past_report_clock_skew_histogram,
            keypair_use_counter,
        }
    }

    async fn step_aggregation_job(
        &self,
        datastore: Arc<Datastore>,
        hpke_keypairs: Arc<HpkeKeypairCache>,
        lease: Lease<AcquiredAggregationJob>,
    ) -> Result<(), Error> {
        match lease.leased().batch_mode() {
            task::BatchMode::TimeInterval => {
                vdaf_dispatch!(lease.leased().vdaf(), (vdaf, VdafType, VERIFY_KEY_LENGTH) => {
                    self.step_aggregation_job_generic::<
                        VERIFY_KEY_LENGTH,
                        TimeInterval,
                        VdafType,
                    >(
                        datastore,
                        hpke_keypairs,
                        vdaf,
                        lease
                    ).await
                })
            }
            task::BatchMode::LeaderSelected { .. } => {
                vdaf_dispatch!(lease.leased().vdaf(), (vdaf, VdafType, VERIFY_KEY_LENGTH) => {
                    self.step_aggregation_job_generic::<
                        VERIFY_KEY_LENGTH,
                        LeaderSelected,
                        VdafType,
                    >(
                        datastore,
                        hpke_keypairs,
                        vdaf,
                        lease
                    ).await
                })
            }
        }
    }

    async fn step_aggregation_job_generic<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        hpke_keypairs: Arc<HpkeKeypairCache>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
    ) -> Result<(), Error> {
        // Read all information about the aggregation job.
        let (task, aggregation_job, report_aggregations) = datastore
            .run_tx("step_aggregation_job_generic", |tx| {
                let (lease, vdaf) = (lease.clone(), vdaf.clone());
                Box::pin(async move {
                    let task_future = tx.get_aggregator_task(lease.leased().task_id());
                    let aggregation_job_future = tx.get_aggregation_job::<SEED_SIZE, B, A>(
                        lease.leased().task_id(),
                        lease.leased().aggregation_job_datastore_id(),
                    );

                    let (task, aggregation_job) = try_join!(task_future, aggregation_job_future)?;

                    let task = task.ok_or_else(|| {
                        datastore::Error::User(
                            anyhow!("couldn't find task {}", lease.leased().task_id()).into(),
                        )
                    })?;
                    let aggregation_job = aggregation_job.ok_or_else(|| {
                        datastore::Error::User(
                            anyhow!(
                                "couldn't find aggregation job {} for task {}",
                                lease.leased().aggregation_job_datastore_id(),
                                *lease.leased().task_id(),
                            )
                            .into(),
                        )
                    })?;

                    let report_aggregations = tx
                        .get_report_aggregations_for_aggregation_job(
                            &vdaf,
                            &Role::Leader,
                            lease.leased().task_id(),
                            lease.leased().aggregation_job_datastore_id(),
                        )
                        .await?;

                    Ok((task, aggregation_job, report_aggregations))
                })
            })
            .await?;

        match task.role() {
            Role::Leader => {
                self.step_aggregation_job_leader(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            Role::Helper => {
                self.step_aggregation_job_helper(
                    datastore,
                    hpke_keypairs,
                    vdaf,
                    lease,
                    task,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            _ => Err(Error::Internal(
                format!("unexpected role {}", task.role()).into(),
            )),
        }
    }

    async fn step_aggregation_job_leader<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // Figure out the next step based on the non-error report aggregation states, and dispatch
        // accordingly.
        let mut saw_init = false;
        let mut saw_continue = false;
        let mut saw_poll = false;
        let mut saw_finished = false;
        for report_aggregation in &report_aggregations {
            match report_aggregation.state() {
                ReportAggregationState::LeaderInit { .. } => saw_init = true,
                ReportAggregationState::LeaderContinue { .. } => saw_continue = true,
                ReportAggregationState::LeaderPollInit { .. }
                | ReportAggregationState::LeaderPollContinue { .. } => saw_poll = true,
                ReportAggregationState::Finished => saw_finished = true,
                ReportAggregationState::Failed { .. } => (), // ignore failed aggregations
                // Impossible helper states
                s => {
                    return Err(Error::Internal(
                        format!(
                            "Leader encountered unexpected ReportAggregationState::{}",
                            s.state_name()
                        )
                        .into(),
                    ));
                }
            }
        }

        match (
            saw_init,
            saw_continue,
            saw_poll,
            saw_finished,
            aggregation_job.dap_id(),
        ) {
            // Only saw report aggregations in state "init" (or failed).
            (true, false, false, false, None) => {
                self.step_aggregation_job_leader_init(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            // Only saw report aggregations in state "continue" (or failed).
            (false, true, false, false, Some(dap_id)) => {
                self.step_aggregation_job_leader_continue(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    *dap_id,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            // Only saw report aggregations in state "poll" (or failed).
            (false, false, true, false, Some(dap_id)) => {
                self.step_aggregation_job_leader_poll(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    *dap_id,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            _ => Err(Error::Internal(
                format!(
                    "unexpected combination of report aggregation states (saw_init = {saw_init},
                    saw_continue = {saw_continue}, saw_poll = {saw_poll},
                    saw_finished = {saw_finished}, aggregation_job.dap_id = {:?})",
                    aggregation_job.dap_id(),
                )
                .into(),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn step_aggregation_job_leader_init<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        mut aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // Only process non-failed report aggregations.
        let report_aggregations: Vec<_> = report_aggregations
            .into_iter()
            .filter(|ra| ra.state().leader_init())
            .collect();
        let report_aggregation_count = report_aggregations.len();

        // Compute the next aggregation step.
        //
        // Shutdown on cancellation: if this request is cancelled, the `receiver` will be dropped.
        // This will cause any attempts to send on `sender` to return a `SendError`, which will be
        // returned from the function passed to `try_for_each`; `try_for_each` will terminate early
        // on receiving an error.
        let (ra_sender, mut ra_receiver) = mpsc::unbounded_channel();
        let (pi_and_sa_sender, mut pi_and_sa_receiver) = mpsc::unbounded_channel();
        let verify_key = task
            .vdaf_verify_key()
            .context("VDAF verification key has wrong length")
            .map_err(|e| Error::Internal(e.into()))?;
        let producer_task = tokio::task::spawn_blocking({
            let parent_span = Span::current();
            let vdaf = vdaf.clone();
            let task_id = *task.id();
            let aggregation_job = aggregation_job.clone();
            let aggregate_step_failure_counter = self.aggregate_step_failure_counter.clone();

            move || {
                let span = info_span!(
                    parent: &parent_span,
                    "step_aggregation_job_aggregate_init threadpool task"
                );
                let ctx = vdaf_application_context(&task_id);

                // Compute report shares to send to helper, and decrypt our input shares &
                // initialize verification state.
                report_aggregations
                    .into_par_iter()
                    .try_for_each(|report_aggregation| {
                        let _entered = span.enter();

                        // Extract report data from the report aggregation state.
                        let ReportAggregationState::LeaderInit {
                            public_extensions,
                            public_share,
                            leader_private_extensions,
                            leader_input_share,
                            helper_encrypted_input_share,
                        } = report_aggregation.state()
                        else {
                            // Panic safety: this can't happen because we filter to only
                            // LeaderInit-state report aggregations before this loop.
                            panic!(
                                "Unexpected report aggregation state: {:?}",
                                report_aggregation.state()
                            );
                        };

                        // Public extensions must be in strictly increasing order of extension type
                        // (DAP-18 §4.4.3); private extensions are validated when the plaintext
                        // input share is decoded.
                        if !extensions_are_strictly_increasing(public_extensions) {
                            debug!(
                                report_id = %report_aggregation.report_id(),
                                "Received report with unsorted public extensions"
                            );
                            aggregate_step_failure_counter
                                .add(1, &[KeyValue::new("type", UNSORTED_EXTENSION)]);
                            return ra_sender
                                .send(report_aggregation.with_state(
                                    ReportAggregationState::Failed {
                                        report_error: ReportError::InvalidMessage,
                                    },
                                ))
                                .map_err(|_| ());
                        }

                        // Check for repeated extensions.
                        let mut extension_types = HashSet::new();
                        if !leader_private_extensions
                            .iter()
                            .chain(public_extensions)
                            .all(|extension| extension_types.insert(extension.extension_type()))
                        {
                            debug!(
                                report_id = %report_aggregation.report_id(),
                                "Received report with duplicate extensions"
                            );
                            aggregate_step_failure_counter
                                .add(1, &[KeyValue::new("type", DUPLICATE_EXTENSION)]);
                            return ra_sender
                                .send(report_aggregation.with_state(
                                    ReportAggregationState::Failed {
                                        report_error: ReportError::InvalidMessage,
                                    },
                                ))
                                .map_err(|_| ());
                        }

                        // Initialize the leader's verification state from the input share.
                        let public_share_bytes = match public_share.get_encoded() {
                            Ok(public_share_bytes) => public_share_bytes,
                            Err(err) => {
                                debug!(
                                    report_id = %report_aggregation.report_id(),
                                    ?err,
                                    "Could not encode public share",
                                );
                                aggregate_step_failure_counter
                                    .add(1, &[KeyValue::new("type", PUBLIC_SHARE_ENCODE_FAILURE)]);
                                return ra_sender
                                    .send(report_aggregation.with_state(
                                        ReportAggregationState::Failed {
                                            report_error: ReportError::InvalidMessage,
                                        },
                                    ))
                                    .map_err(|_| ());
                            }
                        };

                        match trace_span!("VDAF verification (leader initialization)").in_scope(
                            || {
                                vdaf.leader_initialized(
                                    verify_key.as_bytes(),
                                    &ctx,
                                    aggregation_job.aggregation_parameter(),
                                    // DAP report ID is used as VDAF nonce
                                    report_aggregation.report_id().as_ref(),
                                    public_share,
                                    leader_input_share,
                                )
                                .map_err(|ping_pong_error| {
                                    handle_ping_pong_error(
                                        &task_id,
                                        Role::Leader,
                                        report_aggregation.report_id(),
                                        ping_pong_error,
                                        &aggregate_step_failure_counter,
                                    )
                                })
                            },
                        ) {
                            // Initialization succeeded. Store the new state and send the message
                            // to the helper.
                            Ok(Continued {
                                message,
                                verifier_state,
                            }) => pi_and_sa_sender
                                .send((
                                    report_aggregation.ord(),
                                    VerifyInit::new(
                                        ReportShare::new(
                                            ReportMetadata::new(
                                                *report_aggregation.report_id(),
                                                *report_aggregation.time(),
                                                public_extensions.clone(),
                                            ),
                                            public_share_bytes,
                                            helper_encrypted_input_share.clone(),
                                        ),
                                        message.clone(),
                                    ),
                                    SteppedAggregation::new(
                                        report_aggregation,
                                        Either::VerifyState(verifier_state),
                                    ),
                                ))
                                .map_err(|_| ()),
                            Err(report_error) => {
                                ra_sender
                                    .send(report_aggregation.with_state(
                                        ReportAggregationState::Failed { report_error },
                                    ))
                                    .map_err(|_| ())
                            }
                        }
                    })
            }
        });

        let (report_aggregations_to_write, (verify_inits, stepped_aggregations)) = join!(
            async move {
                let mut report_aggregations_to_write = Vec::with_capacity(report_aggregation_count);
                while ra_receiver
                    .recv_many(&mut report_aggregations_to_write, 10)
                    .await
                    > 0
                {}
                report_aggregations_to_write
            },
            async move {
                let mut pis_and_sas = Vec::with_capacity(report_aggregation_count);
                while pi_and_sa_receiver.recv_many(&mut pis_and_sas, 10).await > 0 {}
                pis_and_sas.sort_unstable_by_key(|(ord, _, _)| *ord);
                let (verify_inits, stepped_aggregations): (Vec<_>, Vec<_>) =
                    pis_and_sas.into_iter().map(|(_, pi, sa)| (pi, sa)).unzip();
                (verify_inits, stepped_aggregations)
            },
        );

        // Await the producer task to resume any panics that may have occurred. The only other
        // errors that can occur are: a `JoinError` indicating cancellation, which is impossible
        // because we do not cancel the task; and a `SendError`, which can only happen if this
        // future is cancelled (in which case we will not run this code at all).
        let _ = producer_task.await.map_err(|join_error| {
            if let Ok(reason) = join_error.try_into_panic() {
                panic::resume_unwind(reason);
            }
        });
        assert_eq!(
            report_aggregations_to_write.len() + verify_inits.len(),
            report_aggregation_count
        );
        assert_eq!(verify_inits.len(), stepped_aggregations.len());

        let (resp, retry_after) = if !verify_inits.is_empty() {
            // Construct request, send it to the helper, and process the response.
            let request = AggregationJobInitializeReq::new(
                // Janus uses a single verification key per task.
                0,
                aggregation_job
                    .aggregation_parameter()
                    .get_encoded()
                    .map_err(Error::MessageEncode)?,
                B::aggregation_job_extensions(aggregation_job.partial_batch_identifier()),
                verify_inits,
            );

            let http_response = send_request_to_helper(
                &self.http_client,
                self.backoff.build(),
                Method::POST,
                task.aggregation_job_creation_uri()?,
                AGGREGATION_JOB_CREATION_ROUTE,
                Some(RequestBody {
                    content_type: AggregationJobInitializeReq::MEDIA_TYPE,
                    body: Bytes::from(request.get_encoded().map_err(Error::MessageEncode)?),
                }),
                // The only way a task wouldn't have an aggregator auth token in it is in the
                // taskprov case, and Janus never acts as the leader with taskprov enabled.
                task.aggregator_auth_token().ok_or_else(|| {
                    Error::InvalidConfiguration("no aggregator auth token in task")
                })?,
                &self.http_request_duration_histogram,
            )
            .await?;

            let retry_after = http_response
                .headers()
                .get(RETRY_AFTER)
                .map(parse_retry_after)
                .transpose()?;
            let (helper_aggregation_job_id, step) = http_response
                .headers()
                .aggregation_job_id_from_location(*task.id())
                .map_err(|e| Error::InvalidHelperResponse {
                    resource_type: "aggregation job",
                    description: e.into(),
                })?;
            // Step MUST be 0 after initialization
            // <https://datatracker.ietf.org/doc/html/draft-ietf-ppm-dap-20#section-4.5.4.2>
            if step != AggregationJobStep::from(0) {
                return Err(Error::InvalidHelperResponse {
                    resource_type: "aggregation job",
                    description:
                        "helper indicated nonzero step after aggregation job initialization".into(),
                });
            }

            aggregation_job = aggregation_job.with_state(AggregationJobState::Active {
                helper_aggregation_job_id,
            });

            let body = http_response.body();
            let resp = if !body.is_empty() {
                check_content_type::<AggregationJobResp>(http_response.headers())
                    .map_err(|e| Error::BadContentType(e.into()))?;

                Some(AggregationJobResp::get_decoded(body).map_err(Error::MessageDecode)?)
            } else {
                None
            };

            (resp, retry_after)
        } else {
            // If there are no prepare inits to send (because every report aggregation was filtered
            // by the block above), don't send a request to the Helper at all and process an
            // artificial aggregation job response instead, which will finish the aggregation job.
            (
                Some(AggregationJobResp {
                    verify_resps: Vec::new(),
                }),
                None,
            )
        };

        self.step_aggregation_job_leader_process_response(
            datastore,
            vdaf,
            lease,
            task,
            aggregation_job,
            stepped_aggregations,
            report_aggregations_to_write,
            retry_after.as_ref(),
            resp,
        )
        .await
    }

    async fn step_aggregation_job_leader_continue<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job_dap_id: AggregationJobId,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // Only process non-failed report aggregations.
        let report_aggregations: Vec<_> = report_aggregations
            .into_iter()
            .filter(|ra| ra.state().leader_continue())
            .collect();
        let report_aggregation_count = report_aggregations.len();

        // Visit the report aggregations, ignoring any that have already failed; compute our own
        // next step & transitions to send to the helper.
        //
        // Shutdown on cancellation: if this request is cancelled, the `receiver` will be dropped.
        // This will cause any attempts to send on `sender` to return a `SendError`, which will be
        // returned from the function passed to `try_for_each`; `try_for_each` will terminate early
        // on receiving an error.
        let (ra_sender, mut ra_receiver) = mpsc::unbounded_channel();
        let (pc_and_sa_sender, mut pc_and_sa_receiver) = mpsc::unbounded_channel();
        let producer_task = tokio::task::spawn_blocking({
            let parent_span = Span::current();
            let vdaf = vdaf.clone();
            let task_id = *task.id();
            let aggregate_step_failure_counter = self.aggregate_step_failure_counter.clone();

            move || {
                let span = info_span!(
                    parent: &parent_span,
                    "step_aggregation_job_aggregate_continue threadpool task"
                );
                let ctx = vdaf_application_context(&task_id);

                report_aggregations
                    .into_par_iter()
                    .try_for_each(|report_aggregation| {
                        let _entered = span.enter();

                        let ReportAggregationState::LeaderContinue { continuation } =
                            report_aggregation.state()
                        else {
                            // Panic safety: this can't happen because we filter to only
                            // LeaderContinue-state report aggregations before this loop.
                            panic!(
                                "Unexpected report aggregation state: {:?}",
                                report_aggregation.state()
                            );
                        };

                        let (message, either) =
                            match trace_span!("VDAF verification (leader continuation evaluation)")
                                .in_scope(|| continuation.evaluate(&ctx, &vdaf))
                            {
                                // If we are continuing, then the state can only be Continued or
                                // FinishedWithOutbound. Anything else is illegal.
                                Ok(PingPongState::Continued(Continued {
                                    message,
                                    verifier_state,
                                })) => (message, Either::VerifyState(verifier_state)),
                                Ok(PingPongState::FinishedWithOutbound {
                                    message,
                                    output_share,
                                }) => (message, Either::OutputShare(output_share)),
                                Ok(state) => panic!("Unexpected ping pong state: {state:?}"),
                                Err(error) => {
                                    let report_error = handle_ping_pong_error(
                                        &task_id,
                                        Role::Leader,
                                        report_aggregation.report_id(),
                                        error,
                                        &aggregate_step_failure_counter,
                                    );
                                    return ra_sender
                                        .send(report_aggregation.with_state(
                                            ReportAggregationState::Failed { report_error },
                                        ))
                                        .map_err(|_| ());
                                }
                            };

                        pc_and_sa_sender
                            .send((
                                report_aggregation.ord(),
                                VerifyContinue::new(
                                    *report_aggregation.report_id(),
                                    message.clone(),
                                ),
                                SteppedAggregation::new(report_aggregation, either),
                            ))
                            .map_err(|_| ())
                    })
            }
        });

        let (report_aggregations_to_write, (verify_continues, stepped_aggregations)) = join!(
            async move {
                let mut report_aggregations_to_write = Vec::with_capacity(report_aggregation_count);
                while ra_receiver
                    .recv_many(&mut report_aggregations_to_write, 10)
                    .await
                    > 0
                {}
                report_aggregations_to_write
            },
            async move {
                let mut pcs_and_sas = Vec::with_capacity(report_aggregation_count);
                while pc_and_sa_receiver.recv_many(&mut pcs_and_sas, 10).await > 0 {}
                pcs_and_sas.sort_unstable_by_key(|(ord, _, _)| *ord);
                let (verify_continues, stepped_aggregations): (Vec<_>, Vec<_>) =
                    pcs_and_sas.into_iter().map(|(_, pc, sa)| (pc, sa)).unzip();
                (verify_continues, stepped_aggregations)
            }
        );

        // Await the producer task to resume any panics that may have occurred. The only other
        // errors that can occur are: a `JoinError` indicating cancellation, which is impossible
        // because we do not cancel the task; and a `SendError`, which can only happen if this
        // future is cancelled (in which case we will not run this code at all).
        let _ = producer_task.await.map_err(|join_error| {
            if let Ok(reason) = join_error.try_into_panic() {
                panic::resume_unwind(reason);
            }
        });
        assert_eq!(
            report_aggregations_to_write.len() + verify_continues.len(),
            report_aggregation_count,
        );
        assert_eq!(verify_continues.len(), stepped_aggregations.len());

        // Construct request, send it to the helper, and process the response.
        let request = AggregationJobContinueReq::new(aggregation_job.step(), verify_continues);

        let http_response = send_request_to_helper(
            &self.http_client,
            self.backoff.build(),
            Method::POST,
            task.aggregation_job_uri(aggregation_job_dap_id, Some(aggregation_job.step()))?,
            AGGREGATION_JOB_ROUTE,
            Some(RequestBody {
                content_type: AggregationJobContinueReq::MEDIA_TYPE,
                body: Bytes::from(request.get_encoded().map_err(Error::MessageEncode)?),
            }),
            // The only way a task wouldn't have an aggregator auth token in it is in the taskprov
            // case, and Janus never acts as the leader with taskprov enabled.
            task.aggregator_auth_token()
                .ok_or_else(|| Error::InvalidConfiguration("no aggregator auth token in task"))?,
            &self.http_request_duration_histogram,
        )
        .await?;

        let (retry_after, resp) = self.validate_aggregation_job_resp_headers(
            &http_response,
            *task.id(),
            aggregation_job_dap_id,
            aggregation_job.step(),
        )?;

        self.step_aggregation_job_leader_process_response(
            datastore,
            vdaf,
            lease,
            task,
            aggregation_job,
            stepped_aggregations,
            report_aggregations_to_write,
            retry_after.as_ref(),
            resp,
        )
        .await
    }

    async fn step_aggregation_job_leader_poll<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job_dap_id: AggregationJobId,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // The leader previously initiated or continued this job, and the helper deferred processing
        // it. The leader is now are polling the helper to check if it has stepped the job.
        // Only process non-failed report aggregations; convert non-failed report aggregations into
        // stepped aggregations to be compatible with `process_response_from_helper`.
        let stepped_aggregations: Vec<_> = report_aggregations
            .into_iter()
            .filter_map(|report_aggregation| {
                let leader_state_or_output_share = match report_aggregation.state() {
                    // Leader was in the init state, so re-hydrate the verify state into
                    // PingPongState::Continued.
                    ReportAggregationState::LeaderPollInit { verify_state } => {
                        Ok(Either::VerifyState(verify_state.clone()))
                    }
                    // Leader was in the continue state, so re-evaluate the transition into either
                    // PingPongState::Continued or ::Finished.
                    ReportAggregationState::LeaderPollContinue { continuation } => continuation
                        .evaluate(&vdaf_application_context(task.id()), &vdaf)
                        // The transition has been successfully evaluated in a previous step, so we
                        // never expect this to fail and represent it as Error::Internal.
                        .map_err(|e| Error::Internal(e.into()))
                        .map(|ping_pong_state| match ping_pong_state {
                            PingPongState::Continued(Continued { verifier_state, .. }) => {
                                Either::VerifyState(verifier_state)
                            }
                            PingPongState::Finished { output_share }
                            | PingPongState::FinishedWithOutbound { output_share, .. } => {
                                Either::OutputShare(output_share)
                            }
                        }),

                    _ => return None,
                }
                .map(|leader_state_or_output_share| {
                    SteppedAggregation::new(report_aggregation, leader_state_or_output_share)
                });

                Some(leader_state_or_output_share)
            })
            .collect::<Result<_, _>>()?;

        // Poll the Helper for completion.
        let http_response = send_request_to_helper(
            &self.http_client,
            self.backoff.build(),
            Method::GET,
            task.aggregation_job_uri(aggregation_job_dap_id, Some(aggregation_job.step()))?,
            AGGREGATION_JOB_ROUTE,
            None,
            // The only way a task wouldn't have an aggregator auth token in it is in the taskprov
            // case, and Janus never acts as the leader with taskprov enabled.
            task.aggregator_auth_token()
                .ok_or_else(|| Error::InvalidConfiguration("no aggregator auth token in task"))?,
            &self.http_request_duration_histogram,
        )
        .await?;

        let (retry_after, resp) = self.validate_aggregation_job_resp_headers(
            &http_response,
            *task.id(),
            aggregation_job_dap_id,
            aggregation_job.step(),
        )?;

        self.step_aggregation_job_leader_process_response(
            datastore,
            vdaf,
            lease,
            task,
            aggregation_job,
            stepped_aggregations,
            Vec::new(),
            retry_after.as_ref(),
            resp,
        )
        .await
    }

    fn validate_aggregation_job_resp_headers(
        &self,
        http_response: &HttpResponse,
        task_id: TaskId,
        aggregation_job_dap_id: AggregationJobId,
        step: AggregationJobStep,
    ) -> Result<(Option<RetryAfter>, Option<AggregationJobResp>), Error> {
        let retry_after = http_response
            .headers()
            .get(RETRY_AFTER)
            .map(parse_retry_after)
            .transpose()?;

        let body = http_response.body();
        let resp = if body.is_empty() {
            // Empty response body: the helper is deferring job handling.
            http_response
                .headers()
                .validate_aggregation_job_location(task_id, aggregation_job_dap_id, step)
                .map_err(|e| Error::InvalidHelperResponse {
                    resource_type: "aggregation job",
                    description: e.into(),
                })?;

            None
        } else {
            // Non-empty response body: decode the body and process the response.
            check_content_type::<AggregationJobResp>(http_response.headers())
                .map_err(|e| Error::BadContentType(e.into()))?;
            Some(AggregationJobResp::get_decoded(body).map_err(Error::MessageDecode)?)
        };

        Ok((retry_after, resp))
    }

    #[allow(clippy::too_many_arguments)]
    async fn step_aggregation_job_leader_process_response<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        stepped_aggregations: Vec<SteppedAggregation<SEED_SIZE, A>>,
        report_aggregations_to_write: Vec<ReportAggregation<SEED_SIZE, A>>,
        retry_after: Option<&RetryAfter>,
        helper_resp: Option<AggregationJobResp>,
    ) -> Result<(), Error> {
        match helper_resp {
            None => {
                self.step_aggregation_job_leader_process_response_processing(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    aggregation_job,
                    stepped_aggregations,
                    report_aggregations_to_write,
                    retry_after,
                )
                .await
            }

            Some(AggregationJobResp { verify_resps }) => {
                self.step_aggregation_job_leader_process_response_finished(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    aggregation_job,
                    stepped_aggregations,
                    report_aggregations_to_write,
                    verify_resps,
                )
                .await
            }
        }
    }

    async fn step_aggregation_job_leader_process_response_processing<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        stepped_aggregations: Vec<SteppedAggregation<SEED_SIZE, A>>,
        report_aggregations_to_write: Vec<ReportAggregation<SEED_SIZE, A>>,
        retry_after: Option<&RetryAfter>,
    ) -> Result<(), Error> {
        let task_aggregation_counters = TaskAggregationCounter::default();
        // The leader sent either an init or continue request to the helper, and it indicated that
        // it would defer processing. Any non-failed report aggregations are transitioned to a
        // polling state, allowing them to be polled when the aggregation job is next picked up.
        let report_aggregations_to_write: Vec<_> = report_aggregations_to_write
            .into_iter()
            .chain(stepped_aggregations.into_iter().map(|stepped_aggregation| {
                let polling_state = match (
                    stepped_aggregation.report_aggregation.state(),
                    stepped_aggregation.leader_state_or_output_share,
                ) {
                    // Transition from init state to polling init state
                    (
                        ReportAggregationState::LeaderInit { .. },
                        Either::VerifyState(verify_state),
                    ) => ReportAggregationState::LeaderPollInit { verify_state },
                    // Transition from continue state to polling continue state
                    (ReportAggregationState::LeaderContinue { continuation }, _) => {
                        ReportAggregationState::LeaderPollContinue {
                            continuation: continuation.clone(),
                        }
                    }
                    // We were already polling, so keep polling
                    s @ (ReportAggregationState::LeaderPollInit { .. }, _)
                    | s @ (ReportAggregationState::LeaderPollContinue { .. }, _) => s.0.clone(),
                    // Other state transitions are impossible
                    s => panic!("cannot transition to polling state from state {s:?}"),
                };
                stepped_aggregation
                    .report_aggregation
                    .with_state(polling_state)
            }))
            // Even if we have recovered an output share (i.e., `stepped_aggregation.leader_state`
            // is Finished), we don't include it here: we aren't done with aggregation until we
            // receive a response from the Helper, so it would be incorrect to merge the results
            // into the batch aggregations at this point.
            .map(|ra| WritableReportAggregation::new::<SEED_SIZE, A>(ra, None))
            .collect();

        // Write everything back to storage.
        let metrics = AggregationJobWriterMetrics {
            vdaf_instance: task.vdaf().clone(),
            report_aggregation_success_counter: self.aggregation_success_counter.clone(),
            aggregate_step_failure_counter: self.aggregate_step_failure_counter.clone(),
            aggregated_report_share_dimension_histogram: self
                .aggregated_report_share_dimension_histogram
                .clone(),
        };

        let retry_after = retry_after
            .map(|ra| retry_after_to_duration(datastore.clock(), ra))
            .transpose()?
            .unwrap_or(self.default_async_poll_interval);
        datastore
            .run_tx("process_response_from_helper_processing", |tx| {
                let task_id = *task.id();
                let vdaf = vdaf.clone();
                let metrics = metrics.clone();
                let task_aggregation_counters = task_aggregation_counters.clone();
                let batch_aggregation_shard_count = self.batch_aggregation_shard_count;
                let aggregation_job = aggregation_job.clone();
                let report_aggregations_to_write = report_aggregations_to_write.clone();
                let lease = lease.clone();

                Box::pin(async move {
                    try_join!(
                        AggregationJobWriter::<SEED_SIZE, B, A, UpdateWrite>::put_and_write(
                            task_id,
                            batch_aggregation_shard_count,
                            &vdaf,
                            tx,
                            aggregation_job,
                            report_aggregations_to_write,
                            Some(metrics),
                            task_aggregation_counters,
                        ),
                        tx.release_aggregation_job(&lease, Some(&retry_after)),
                    )?;
                    Ok(())
                })
            })
            .await?;

        write_task_aggregation_counter(
            datastore,
            self.task_counter_shard_count,
            *task.id(),
            task_aggregation_counters,
        );

        Ok(())
    }

    async fn step_aggregation_job_leader_process_response_finished<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        stepped_aggregations: Vec<SteppedAggregation<SEED_SIZE, A>>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
        verify_resps: Vec<VerifyResp>,
    ) -> Result<(), Error> {
        // Handle response, computing the new report aggregations to be stored.
        let task_aggregation_counters = TaskAggregationCounter::default();
        let expected_report_aggregation_count =
            report_aggregations.len() + stepped_aggregations.len();

        // None of these report shares finished, and thus they have no output shares.
        let mut report_aggregations_to_write = report_aggregations
            .into_iter()
            .map(|report_aggregation| {
                WritableReportAggregation::new::<SEED_SIZE, A>(report_aggregation, None)
            })
            .collect();

        if stepped_aggregations.len() != verify_resps.len() {
            return Err(Error::Internal(
                "missing, duplicate, out-of-order, or unexpected verify steps in response".into(),
            ));
        }
        for (stepped_aggregation, helper_verify_resp) in
            stepped_aggregations.iter().zip(&verify_resps)
        {
            if stepped_aggregation.report_aggregation.report_id() != helper_verify_resp.report_id()
            {
                return Err(Error::Internal(
                    "missing, duplicate, out-of-order, or unexpected verify steps in response"
                        .into(),
                ));
            }
        }

        // Shutdown on cancellation: if this request is cancelled, the `receiver` will be dropped.
        // This will cause any attempts to send on `sender` to return a `SendError`, which will be
        // returned from the function passed to `try_for_each`; `try_for_each` will terminate early
        // on receiving an error.
        let (ra_sender, mut ra_receiver) = mpsc::unbounded_channel();
        let producer_task = tokio::task::spawn_blocking({
            let parent_span = Span::current();
            let vdaf = vdaf.clone();
            let task_id = *task.id();
            let aggregation_job = aggregation_job.clone();
            let aggregate_step_failure_counter = self.aggregate_step_failure_counter.clone();
            let task_aggregation_counters = task_aggregation_counters.clone();

            move || {
                let span = info_span!(
                    parent: &parent_span,
                    "process_response_from_helper threadpool task"
                );
                let ctx = vdaf_application_context(&task_id);

                stepped_aggregations
                    .into_par_iter()
                    .zip(verify_resps)
                    .try_for_each(|(stepped_aggregation, helper_verify_resp)| {
                        let _entered = span.enter();

                        let (new_state, output_share) = match (
                            stepped_aggregation.leader_state_or_output_share,
                            helper_verify_resp.result(),
                        ) {
                            // Leader is in state continued, incoming helper message is continue.
                            // Leader continues.
                            // This can happen while handling a response to AggregationJobInitReq or
                            // AggregationJobContinueReq.
                            (
                                Either::VerifyState(leader_verify_state),
                                VerifyStepResult::Continue {
                                    message: helper_verify_msg,
                                },
                            ) => {
                                let continuation_and_state =
                                    trace_span!("VDAF verification (leader continuation)")
                                        .in_scope(|| {
                                            vdaf.leader_continued(
                                                &ctx,
                                                aggregation_job.aggregation_parameter(),
                                                leader_verify_state.clone(),
                                                helper_verify_msg,
                                            )
                                            .and_then(|c| Ok((c.clone(), c.evaluate(&ctx, &vdaf)?)))
                                            .map_err(
                                                |ping_pong_error| {
                                                    let report_error = handle_ping_pong_error(
                                                        &task_id,
                                                        Role::Leader,
                                                        stepped_aggregation
                                                            .report_aggregation
                                                            .report_id(),
                                                        ping_pong_error,
                                                        &aggregate_step_failure_counter,
                                                    );

                                                    task_aggregation_counters
                                                        .increment_with_report_error(report_error);
                                                    report_error
                                                },
                                            )
                                        });

                                match continuation_and_state {
                                    // Leader has an outbound message: continue.
                                    // n.b. it's possible we finished and recovered an output share
                                    // at the VDAF level but we cannot finish at the DAP layer and
                                    // commit the output share until we get confirmation from the
                                    // Helper that they finished, too.
                                    Ok((
                                        continuation,
                                        PingPongState::Continued(_)
                                        | PingPongState::FinishedWithOutbound { .. },
                                    )) => (
                                        ReportAggregationState::LeaderContinue { continuation },
                                        None,
                                    ),
                                    // Leader finished with no outbound message: commit the output
                                    // share
                                    Ok((_, PingPongState::Finished { output_share })) => {
                                        (ReportAggregationState::Finished, Some(output_share))
                                    }
                                    // Leader failed: reject the output share.
                                    Err(report_error) => {
                                        (ReportAggregationState::Failed { report_error }, None)
                                    }
                                }
                            }
                            // If helper continued but leader is in any state but continue, that's
                            // illegal.
                            (_, VerifyStepResult::Continue { .. }) => {
                                warn!(
                                    report_id = %stepped_aggregation.report_aggregation.report_id(),
                                    "Helper continued but Leader did not",
                                );
                                aggregate_step_failure_counter
                                    .add(1, &[KeyValue::new("type", CONTINUE_MISMATCH)]);
                                task_aggregation_counters
                                    .increment_with_report_error(ReportError::VdafVerifyError);
                                (
                                    ReportAggregationState::Failed {
                                        report_error: ReportError::VdafVerifyError,
                                    },
                                    None,
                                )
                            }
                            // Leader is in state finished with outbound, incoming helper message is
                            // finished. Leader commits output share.
                            // This can only happen while handling a response to
                            // AggregationJobContinueReq.
                            (Either::OutputShare(output_share), VerifyStepResult::Finished) => {
                                (ReportAggregationState::Finished, Some(output_share.clone()))
                            }
                            // If helper finished but leader is in any state but finished, that's
                            // illegal.
                            (_, VerifyStepResult::Finished) => {
                                warn!(
                                    report_id = %stepped_aggregation.report_aggregation.report_id(),
                                    "Helper finished but Leader did not",
                                );
                                aggregate_step_failure_counter
                                    .add(1, &[KeyValue::new("type", FINISH_MISMATCH)]);
                                task_aggregation_counters
                                    .increment_with_report_error(ReportError::VdafVerifyError);
                                (
                                    ReportAggregationState::Failed {
                                        report_error: ReportError::VdafVerifyError,
                                    },
                                    None,
                                )
                            }
                            // Leader is in state continued or finished with outbound, incoming
                            // helper message is rejected. Leader drops this report.
                            // This can happen while handling a response to AggregationJobInitReq or
                            // AggregationJobContinueReq.
                            (_, VerifyStepResult::Reject(err)) => {
                                // TODO(#236): We record the error but not that it was the helper
                                // that encountered it, so after the fact we can't tell which
                                // aggregator rejected the report.
                                info!(
                                    report_id = %stepped_aggregation.report_aggregation.report_id(),
                                    helper_error = ?err,
                                    "Helper couldn't step report aggregation",
                                );
                                aggregate_step_failure_counter
                                    .add(1, &[KeyValue::new("type", HELPER_STEP_FAILURE)]);
                                task_aggregation_counters.increment_with_helper_report_error(*err);
                                (ReportAggregationState::Failed { report_error: *err }, None)
                            }
                        };

                        ra_sender
                            .send(WritableReportAggregation::new::<SEED_SIZE, A>(
                                stepped_aggregation.report_aggregation.with_state(new_state),
                                output_share,
                            ))
                            .map_err(drop)
                    })
            }
        });

        while ra_receiver
            .recv_many(&mut report_aggregations_to_write, 10)
            .await
            > 0
        {}

        // Await the producer task to resume any panics that may have occurred. The only other
        // errors that can occur are: a `JoinError` indicating cancellation, which is impossible
        // because we do not cancel the task; and a `SendError`, which can only happen if this
        // future is cancelled (in which case we will not run this code at all).
        let _ = producer_task.await.map_err(|join_error| {
            if let Ok(reason) = join_error.try_into_panic() {
                panic::resume_unwind(reason);
            }
        });
        assert_eq!(
            report_aggregations_to_write.len(),
            expected_report_aggregation_count
        );

        // Write everything back to storage.
        let metrics = AggregationJobWriterMetrics {
            vdaf_instance: task.vdaf().clone(),
            report_aggregation_success_counter: self.aggregation_success_counter.clone(),
            aggregate_step_failure_counter: self.aggregate_step_failure_counter.clone(),
            aggregated_report_share_dimension_histogram: self
                .aggregated_report_share_dimension_histogram
                .clone(),
        };
        let new_step = aggregation_job.step().increment();
        let aggregation_job = aggregation_job.with_step(new_step);

        datastore
            .run_tx("process_response_from_helper_finished", |tx| {
                let task_id = *task.id();
                let vdaf = vdaf.clone();
                let metrics = metrics.clone();
                let task_aggregation_counters = task_aggregation_counters.clone();
                let aggregation_job = aggregation_job.clone();
                let report_aggregations_to_write = report_aggregations_to_write.clone();
                let batch_aggregation_shard_count = self.batch_aggregation_shard_count;
                let lease = lease.clone();

                Box::pin(async move {
                    try_join!(
                        AggregationJobWriter::<SEED_SIZE, B, A, UpdateWrite>::put_and_write(
                            task_id,
                            batch_aggregation_shard_count,
                            &vdaf,
                            tx,
                            aggregation_job,
                            report_aggregations_to_write,
                            Some(metrics),
                            task_aggregation_counters,
                        ),
                        tx.release_aggregation_job(&lease, None),
                    )?;
                    Ok(())
                })
            })
            .await?;

        write_task_aggregation_counter(
            datastore,
            self.task_counter_shard_count,
            *task.id(),
            task_aggregation_counters,
        );

        Ok(())
    }

    async fn step_aggregation_job_helper<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        hpke_keypairs: Arc<HpkeKeypairCache>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // Figure out the next step based on the non-error report aggregation states, and dispatch
        // accordingly.
        let mut saw_init = false;
        let mut saw_continue = false;
        let mut saw_finished = false;
        for report_aggregation in &report_aggregations {
            match report_aggregation.state() {
                ReportAggregationState::HelperInitProcessing { .. } => saw_init = true,
                ReportAggregationState::HelperContinueProcessing { .. } => saw_continue = true,
                ReportAggregationState::Finished => saw_finished = true,
                ReportAggregationState::Failed { .. } => continue, // ignore failed aggregations
                // Impossible leader states
                s => {
                    return Err(Error::Internal(
                        format!(
                            "Helper encountered unexpected ReportAggregationState::{}",
                            s.state_name()
                        )
                        .into(),
                    ));
                }
            }
        }

        match (
            saw_init,
            saw_continue,
            saw_finished,
            aggregation_job.dap_id(),
        ) {
            // Only saw report aggregations in states HelperInitProcessing or Failed.
            (true, false, false, Some(dap_id)) => {
                self.step_aggregation_job_helper_init(
                    datastore,
                    hpke_keypairs,
                    vdaf,
                    lease,
                    task,
                    *dap_id,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            // Only saw report aggregations in state HelperContinueProcessing or Failed.
            (false, true, false, Some(dap_id)) => {
                self.step_aggregation_job_helper_continue(
                    datastore,
                    vdaf,
                    lease,
                    task,
                    *dap_id,
                    aggregation_job,
                    report_aggregations,
                )
                .await
            }

            _ => Err(Error::Internal(
                format!(
                    "unexpected combination of report aggregation states (saw_init = {saw_init},
                    saw_continue = {saw_continue}, saw_finished = {saw_finished},
                    aggregation_job.dap_id = {:?})",
                    aggregation_job.dap_id(),
                )
                .into(),
            )),
        }
    }

    async fn step_aggregation_job_helper_init<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        hpke_keypairs: Arc<HpkeKeypairCache>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        helper_aggregation_job_id: AggregationJobId,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // Only process report aggregations in the HelperInitProcessing state.
        let report_aggregations = report_aggregations
            .into_iter()
            .filter(|ra| ra.state().helper_init_processing())
            .collect();

        let task_aggregation_counters = TaskAggregationCounter::default();

        // Compute the next aggregation step.
        let aggregation_job = aggregation_job.with_state(AggregationJobState::AwaitingRequest {
            helper_aggregation_job_id,
        });
        let report_aggregations = compute_helper_aggregate_init(
            datastore.clock(),
            hpke_keypairs,
            &vdaf,
            AggregateInitMetrics::new(
                self.aggregate_step_failure_counter.clone(),
                self.early_report_clock_skew_histogram.clone(),
                self.past_report_clock_skew_histogram.clone(),
                self.keypair_use_counter.clone(),
            ),
            &task,
            aggregation_job.aggregation_parameter(),
            report_aggregations,
        )
        .await?;

        // Write results back to datastore.
        let metrics = AggregationJobWriterMetrics {
            vdaf_instance: task.vdaf().clone(),
            report_aggregation_success_counter: self.aggregation_success_counter.clone(),
            aggregate_step_failure_counter: self.aggregate_step_failure_counter.clone(),
            aggregated_report_share_dimension_histogram: self
                .aggregated_report_share_dimension_histogram
                .clone(),
        };

        datastore
            .run_tx("aggregate_init_driver_write", |tx| {
                let vdaf = vdaf.clone();
                let lease = lease.clone();
                let task_id = *task.id();
                let metrics = metrics.clone();
                let task_aggregation_counters = task_aggregation_counters.clone();
                let aggregation_job = aggregation_job.clone();
                let report_aggregations = report_aggregations.clone();
                let batch_aggregation_shard_count = self.batch_aggregation_shard_count;

                Box::pin(async move {
                    try_join!(
                        AggregationJobWriter::<SEED_SIZE, B, A, UpdateWrite>::put_and_write(
                            task_id,
                            batch_aggregation_shard_count,
                            &vdaf,
                            tx,
                            aggregation_job,
                            report_aggregations,
                            Some(metrics),
                            task_aggregation_counters,
                        ),
                        tx.release_aggregation_job(&lease, None),
                    )
                })
            })
            .await?;

        write_task_aggregation_counter(
            datastore,
            self.task_counter_shard_count,
            *task.id(),
            task_aggregation_counters,
        );

        Ok(())
    }

    async fn step_aggregation_job_helper_continue<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        datastore: Arc<Datastore>,
        vdaf: A,
        lease: Lease<AcquiredAggregationJob>,
        task: AggregatorTask,
        helper_aggregation_job_id: AggregationJobId,
        aggregation_job: AggregationJob<SEED_SIZE, B, A>,
        report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
    ) -> Result<(), Error> {
        // Only process report aggregations in the HelperContinueProcessing state.
        let report_aggregations = report_aggregations
            .into_iter()
            .filter(|ra| ra.state().helper_continue_processing())
            .collect();

        let task_aggregation_counters = TaskAggregationCounter::default();

        // Compute the next aggregation step.
        let aggregation_job = aggregation_job.with_state(AggregationJobState::AwaitingRequest {
            helper_aggregation_job_id,
        });
        let report_aggregations = compute_helper_aggregate_continue(
            &vdaf,
            AggregateContinueMetrics::new(
                self.aggregate_step_failure_counter.clone(),
                &task_aggregation_counters,
            ),
            *task.id(),
            aggregation_job.aggregation_parameter(),
            report_aggregations,
        )
        .await;

        // Write results back to datastore.
        let metrics = AggregationJobWriterMetrics {
            vdaf_instance: task.vdaf().clone(),
            report_aggregation_success_counter: self.aggregation_success_counter.clone(),
            aggregate_step_failure_counter: self.aggregate_step_failure_counter.clone(),
            aggregated_report_share_dimension_histogram: self
                .aggregated_report_share_dimension_histogram
                .clone(),
        };

        datastore
            .run_tx("aggregate_continue_driver_write", |tx| {
                let vdaf = vdaf.clone();
                let lease = lease.clone();
                let task_id = *task.id();
                let metrics = metrics.clone();
                let aggregation_job = aggregation_job.clone();
                let report_aggregations = report_aggregations.clone();
                let task_aggregation_counters = task_aggregation_counters.clone();
                let batch_aggregation_shard_count = self.batch_aggregation_shard_count;

                Box::pin(async move {
                    try_join!(
                        AggregationJobWriter::<SEED_SIZE, B, A, UpdateWrite>::put_and_write(
                            task_id,
                            batch_aggregation_shard_count,
                            &vdaf,
                            tx,
                            aggregation_job,
                            report_aggregations,
                            Some(metrics),
                            task_aggregation_counters,
                        ),
                        tx.release_aggregation_job(&lease, None),
                    )?;
                    Ok(())
                })
            })
            .await?;

        write_task_aggregation_counter(
            datastore,
            self.task_counter_shard_count,
            *task.id(),
            task_aggregation_counters,
        );

        Ok(())
    }

    async fn abandon_aggregation_job(
        &self,
        datastore: Arc<Datastore>,
        lease: Lease<AcquiredAggregationJob>,
    ) -> Result<(), Error> {
        self.job_cancel_counter.add(1, &[]);
        match lease.leased().batch_mode() {
            task::BatchMode::TimeInterval => {
                vdaf_dispatch!(lease.leased().vdaf(), (vdaf, VdafType, VERIFY_KEY_LENGTH) => {
                    self.cancel_aggregation_job_generic::<
                        VERIFY_KEY_LENGTH,
                        TimeInterval,
                        VdafType,
                    >(vdaf, datastore, lease)
                    .await
                })
            }
            task::BatchMode::LeaderSelected { .. } => {
                vdaf_dispatch!(lease.leased().vdaf(), (vdaf, VdafType, VERIFY_KEY_LENGTH) => {
                    self.cancel_aggregation_job_generic::<
                        VERIFY_KEY_LENGTH,
                        LeaderSelected,
                        VdafType,
                    >(vdaf, datastore, lease)
                    .await
                })
            }
        }
    }

    async fn cancel_aggregation_job_generic<
        const SEED_SIZE: usize,
        B: CollectableBatchMode,
        A: AsyncAggregator<SEED_SIZE>,
    >(
        &self,
        vdaf: A,
        datastore: Arc<Datastore>,
        lease: Lease<AcquiredAggregationJob>,
    ) -> Result<(), Error> {
        let batch_aggregation_shard_count = self.batch_aggregation_shard_count;
        let (aggregation_job_uri, aggregator_auth_token) = datastore
            .run_tx("cancel_aggregation_job_generic", |tx| {
                let (vdaf, lease) = (vdaf.clone(), lease.clone());

                Box::pin(async move {
                    // On abandoning an aggregation job, we update the aggregation job's state field
                    // to Abandoned, but leave all other state (e.g. report aggregations) alone to
                    // ease debugging.
                    let (task, aggregation_job) = try_join!(
                        tx.get_aggregator_task(lease.leased().task_id()),
                        tx.get_aggregation_job::<SEED_SIZE, B, A>(
                            lease.leased().task_id(),
                            lease.leased().aggregation_job_datastore_id()
                        ),
                    )?;

                    let task = task.ok_or_else(|| {
                        datastore::Error::User(
                            anyhow!("couldn't find task {}", lease.leased().task_id()).into(),
                        )
                    })?;
                    let aggregation_job = aggregation_job.ok_or_else(|| {
                        datastore::Error::User(
                            anyhow!(
                                "couldn't find aggregation job {} for task {}",
                                lease.leased().aggregation_job_datastore_id(),
                                lease.leased().task_id()
                            )
                            .into(),
                        )
                    })?;
                    let helper_aggregation_job_id = aggregation_job.dap_id().copied();
                    let aggregation_job =
                        aggregation_job.with_state(AggregationJobState::Abandoned {
                            helper_aggregation_job_id,
                        });

                    let report_aggregations = tx
                        .get_report_aggregations_for_aggregation_job(
                            &vdaf,
                            &Role::Leader,
                            lease.leased().task_id(),
                            lease.leased().aggregation_job_datastore_id(),
                        )
                        .await?
                        .into_iter()
                        .map(|ra| WritableReportAggregation::new::<SEED_SIZE, A>(ra, None))
                        .collect();

                    let aggregation_job_uri = aggregation_job
                        .dap_id()
                        .map(|job_id| task.aggregation_job_uri(*job_id, None));
                    let aggregator_auth_token = task.aggregator_auth_token().cloned();

                    try_join!(
                        AggregationJobWriter::<SEED_SIZE, B, A, UpdateWrite>::put_and_write(
                            *task.id(),
                            batch_aggregation_shard_count,
                            &vdaf,
                            tx,
                            aggregation_job,
                            report_aggregations,
                            None,
                            TaskAggregationCounter::default(),
                        ),
                        tx.release_aggregation_job(&lease, None),
                    )?;

                    Ok((aggregation_job_uri, aggregator_auth_token))
                })
            })
            .await?;

        // We are giving up on the aggregation job. Delete in the helper so they can clean up
        // resources, too. Because DAP aggregators are not required to implement DELETE on
        // aggregation jobs, we don't check whether this succeeds, though failures will still show
        // up in the HTTP request duration histogram.
        //
        // https://datatracker.ietf.org/doc/html/draft-ietf-ppm-dap-09#section-4.5.2.2-20
        if let Some(aggregation_job_uri) = aggregation_job_uri {
            let _ = send_request_to_helper(
                &self.http_client,
                self.backoff.build(),
                Method::DELETE,
                aggregation_job_uri?,
                AGGREGATION_JOB_ROUTE,
                None,
                // The only way a task wouldn't have an aggregator auth token in it is in the
                // taskprov case, and Janus never acts as the leader with taskprov enabled.
                &aggregator_auth_token.ok_or_else(|| {
                    Error::InvalidConfiguration("task has no aggregator auth token")
                })?,
                &self.http_request_duration_histogram,
            )
            .await;
        }
        Ok(())
    }

    /// Produce a closure for use as a `[JobDriver::JobAcquirer]`.
    pub fn make_incomplete_job_acquirer_callback(
        &self,
        datastore: Arc<Datastore>,
        lease_duration: Duration,
    ) -> impl Fn(
        usize,
    )
        -> BoxFuture<'static, Result<Vec<Lease<AcquiredAggregationJob>>, datastore::Error>>
    + use<R> {
        move |max_acquire_count: usize| {
            let datastore = Arc::clone(&datastore);

            Box::pin(async move {
                datastore
                    .run_tx("acquire_aggregation_jobs", |tx| {
                        Box::pin(async move {
                            tx.acquire_incomplete_aggregation_jobs(
                                &lease_duration,
                                max_acquire_count,
                            )
                            .await
                        })
                    })
                    .await
            })
        }
    }

    /// Produce a closure for use as a `[JobDriver::JobStepper]`.
    pub fn make_job_stepper_callback(
        self: Arc<Self>,
        datastore: Arc<Datastore>,
        maximum_attempts_before_failure: usize,
    ) -> impl Fn(Lease<AcquiredAggregationJob>) -> BoxFuture<'static, Result<(), Error>> {
        let hpke_keypairs = Arc::new(Mutex::new(None));

        move |lease| {
            let this = Arc::clone(&self);
            let datastore = Arc::clone(&datastore);
            let hpke_keypairs = Arc::clone(&hpke_keypairs);
            let lease = lease.clone();

            Box::pin(async move {
                let attempts = lease.lease_attempts();
                if attempts > maximum_attempts_before_failure {
                    warn!(
                        attempts = %lease.lease_attempts(),
                        max_attempts = %maximum_attempts_before_failure,
                        "Abandoning job due to too many failed attempts"
                    );
                    return this.abandon_aggregation_job(datastore, lease).await;
                }

                if attempts > 1 {
                    this.job_retry_counter.add(1, &[]);
                }

                let hpke_keypairs = {
                    let mut hpke_keypairs = hpke_keypairs.lock().await;
                    match hpke_keypairs.as_ref() {
                        Some(hpke_keypairs) => Arc::clone(hpke_keypairs),
                        None => {
                            let hk = Arc::new(
                                HpkeKeypairCache::new(
                                    Arc::clone(&datastore),
                                    this.hpke_configs_refresh_interval,
                                    // We can omit configuration for ciphersuite priority here,
                                    // because the aggregation job driver only needs to perform
                                    // decryption, and is not involved in advertising public keys.
                                    HpkeKeypairCache::HPKE_ALGORITHM_PRIORITY_NO_PREFERENCE,
                                    this.keypair_use_counter.clone(),
                                )
                                .await?,
                            );
                            *hpke_keypairs = Some(Arc::clone(&hk));
                            hk
                        }
                    }
                };

                match this
                    .step_aggregation_job(
                        Arc::clone(&datastore),
                        Arc::clone(&hpke_keypairs),
                        lease.clone(),
                    )
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(error) => {
                        if !Self::is_retryable_error(&error) {
                            // Make a best-effort attempt to immediately cancel the aggregation job.
                            // on fatal errors. This protects the helper from performing wasted
                            // work.
                            //
                            // Cancellation might fail, but we will return the first error, since
                            // that's the more interesting error for debugging purposes.
                            //
                            // If cancellation fails, the job will be picked up again. This isn't
                            // a big deal, since stepping an aggregation job is idempotent. It would
                            // just be some wasted work next time around.
                            warn!(
                                %attempts,
                                max_attempts = %maximum_attempts_before_failure,
                                ?error,
                                "Abandoning job due to fatal error"
                            );
                            if let Err(error) = this.abandon_aggregation_job(datastore, lease).await
                            {
                                error!(error = ?error, "Failed to abandon job");
                            }
                        }
                        Err(error)
                    }
                }
            })
        }
    }

    /// Determines whether the given [`Error`] is retryable in the context of aggregation job
    /// processing.
    fn is_retryable_error(error: &Error) -> bool {
        match error {
            Error::Http(http_error_response) => {
                is_retryable_http_status(http_error_response.status())
            }
            Error::HttpClient(error) => is_retryable_http_client_error(error),
            Error::Datastore(error) => match error {
                datastore::Error::Db(_) | datastore::Error::Pool(_) => true,
                datastore::Error::User(error) => match error.downcast_ref::<Error>() {
                    Some(error) => Self::is_retryable_error(error),
                    None => false,
                },
                _ => false,
            },
            _ => false,
        }
    }

    /// Convenience method to construct an [`HpkeKeypairCache`] in tests, to be passed to other
    /// methods.
    #[cfg(feature = "test-util")]
    async fn make_keypair_cache(&self, datastore: &Arc<Datastore>) -> Arc<HpkeKeypairCache> {
        Arc::new(
            HpkeKeypairCache::new(
                Arc::clone(datastore),
                self.hpke_configs_refresh_interval,
                HpkeKeypairCache::HPKE_ALGORITHM_PRIORITY_NO_PREFERENCE,
                self.keypair_use_counter.clone(),
            )
            .await
            .unwrap(),
        )
    }
}

/// SteppedAggregation represents a report aggregation along with the associated verification-state.
struct SteppedAggregation<const SEED_SIZE: usize, A: AsyncAggregator<SEED_SIZE>> {
    report_aggregation: ReportAggregation<SEED_SIZE, A>,
    leader_state_or_output_share: Either<A::VerifyState, A::OutputShare>,
}

impl<const SEED_SIZE: usize, A: AsyncAggregator<SEED_SIZE>> SteppedAggregation<SEED_SIZE, A> {
    fn new(
        report_aggregation: ReportAggregation<SEED_SIZE, A>,
        leader_state_or_output_share: Either<A::VerifyState, A::OutputShare>,
    ) -> Self {
        Self {
            report_aggregation,
            leader_state_or_output_share,
        }
    }
}

#[derive(Debug)]
enum Either<PS, OS> {
    VerifyState(PS),
    OutputShare(OS),
}

fn parse_retry_after(header_value: &HeaderValue) -> Result<RetryAfter, Error> {
    RetryAfter::try_from(header_value)
        .context("couldn't parse retry-after header")
        .map_err(|err| Error::BadRequest(err.into()))
}

fn retry_after_to_duration(clock: &dyn Clock, retry_after: &RetryAfter) -> Result<Duration, Error> {
    match retry_after {
        RetryAfter::Delay(duration) => Ok(*duration),
        RetryAfter::DateTime(next_retry_time) => {
            let now = UNIX_EPOCH + Duration::from_secs(clock.now().as_seconds_since_epoch());
            if &now > next_retry_time {
                return Ok(Duration::ZERO);
            }
            next_retry_time
                .duration_since(now)
                .context("computing retry-after duration")
                .map_err(|err| Error::Internal(err.into()))
        }
    }
}
