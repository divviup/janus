//! Implements portions of aggregation job continuation for the Helper.

use std::panic;

use assert_matches::assert_matches;
use janus_aggregator_core::{
    AsyncAggregator,
    datastore::{
        models::{ReportAggregation, ReportAggregationState},
        task_counters::TaskAggregationCounter,
    },
};
use janus_core::vdaf::vdaf_application_context;
use janus_messages::{Role, TaskId, VerifyResp, VerifyStepResult};
use opentelemetry::metrics::Counter;
use prio::topology::ping_pong::{Continued, PingPongState, PingPongTopology as _};
use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};
use tokio::sync::mpsc;
use tracing::{Span, info_span, trace_span};

use crate::aggregator::{
    aggregation_job_writer::WritableReportAggregation, handle_ping_pong_error,
};

#[derive(Clone)]
pub struct AggregateContinueMetrics {
    /// Counters tracking the number of failures to step client reports through the aggregation
    /// process.
    aggregate_step_failure_counter: Counter<u64>,
    /// Per-task counters tracking report aggregation outcomes.
    task_aggregation_counter: TaskAggregationCounter,
}

impl AggregateContinueMetrics {
    pub fn new(
        aggregate_step_failure_counter: Counter<u64>,
        task_aggregation_counter: &TaskAggregationCounter,
    ) -> Self {
        Self {
            aggregate_step_failure_counter,
            task_aggregation_counter: task_aggregation_counter.clone(),
        }
    }
}

/// Given report aggregations in the `HelperContinueProcessing` state, this function computes the
/// next step of the aggregation; the returned [`WritableReportAggregation`]s correspond to the
/// provided report aggregations and will be in the `HelperContinue`, `Finished`, or `Failed`
/// states.
///
/// Only report aggregations in the `HelperContinueProcessing` state can be provided. The caller
/// must filter report aggregations which are in other states (e.g. `Failed`) prior to calling this
/// function.
///
/// ### Panics
///
/// Panics if a provided report aggregation is in a state other than `HelperContinueProcessing`.
pub async fn compute_helper_aggregate_continue<const SEED_SIZE: usize, A>(
    vdaf: &A,
    metrics: AggregateContinueMetrics,
    task_id: TaskId,
    aggregation_parameter: &A::AggregationParam,
    report_aggregations: Vec<ReportAggregation<SEED_SIZE, A>>,
) -> Vec<WritableReportAggregation<A::OutputShare, ReportAggregation<SEED_SIZE, A>>>
where
    A: AsyncAggregator<SEED_SIZE>,
{
    let report_aggregation_count = report_aggregations.len();

    // Shutdown on cancellation: if this request is cancelled, the `receiver` will be dropped.
    // This will cause any attempts to send on `sender` to return a `SendError`, which will be
    // returned from the function passed to `try_for_each_with`; `try_for_each_with` will
    // terminate early on receiving an error.
    let (sender, mut receiver) = mpsc::unbounded_channel();
    let producer_task = tokio::task::spawn_blocking({
        let parent_span = Span::current();
        let metrics = metrics.clone();
        let vdaf = vdaf.clone();
        let aggregation_parameter = aggregation_parameter.clone();

        move || {
            let span = info_span!(parent: &parent_span, "step_aggregation_job threadpool task");
            let ctx = vdaf_application_context(&task_id);

            report_aggregations
                .into_par_iter()
                .try_for_each(|report_aggregation| {
                    let _entered = span.enter();

                    // Assert safety: this function should only be called with report
                    // aggregations in the HelperContinueProcessing state.
                    let (verify_state, verify_continue) = assert_matches!(
                        report_aggregation.state(),
                        ReportAggregationState::HelperContinueProcessing{
                            verify_state,
                            verify_continue
                        } => (verify_state, verify_continue)
                    );

                    let (report_aggregation_state, verify_step_result, output_share) =
                        trace_span!("VDAF verification (helper continuation)")
                            .in_scope(|| {
                                // Continue with the incoming message.
                                vdaf.helper_continued(
                                    &ctx,
                                    &aggregation_parameter,
                                    verify_state.clone(),
                                    verify_continue.message(),
                                )
                                .and_then(|continuation| {
                                    Ok(match continuation.evaluate(&ctx, &vdaf)? {
                                        // Helper did not finish. Store the new state, respond to
                                        // the leader with the message, and await the next message
                                        // from the Leader to advance verification.
                                        PingPongState::Continued(Continued {
                                            verifier_state,
                                            message,
                                        }) => (
                                            ReportAggregationState::HelperContinue {
                                                verify_state: verifier_state,
                                            },
                                            VerifyStepResult::Continue { message },
                                            None,
                                        ),

                                        // Helper finished with an outbound message. Commit the
                                        // output share and respond to the leader with the final
                                        // message.
                                        PingPongState::FinishedWithOutbound {
                                            output_share,
                                            message,
                                        } => (
                                            ReportAggregationState::Finished,
                                            VerifyStepResult::Continue { message },
                                            Some(output_share),
                                        ),

                                        // Helper finished. Commit the output share and respond to
                                        // the leader with a finished message.
                                        PingPongState::Finished { output_share } => (
                                            ReportAggregationState::Finished,
                                            VerifyStepResult::Finished,
                                            Some(output_share),
                                        ),
                                    })
                                })
                            })
                            .map_err(|error| {
                                handle_ping_pong_error(
                                    &task_id,
                                    Role::Leader,
                                    verify_continue.report_id(),
                                    error,
                                    &metrics.aggregate_step_failure_counter,
                                )
                            })
                            .unwrap_or_else(|report_error| {
                                metrics
                                    .task_aggregation_counter
                                    .increment_with_report_error(report_error);
                                (
                                    ReportAggregationState::Failed { report_error },
                                    VerifyStepResult::Reject(report_error),
                                    None,
                                )
                            });

                    let report_id = *report_aggregation.report_id();
                    sender
                        .send(WritableReportAggregation::new::<SEED_SIZE, A>(
                            report_aggregation
                                .with_state(report_aggregation_state)
                                .with_last_verify_resp(Some(VerifyResp::new(
                                    report_id,
                                    verify_step_result,
                                ))),
                            output_share,
                        ))
                        .map_err(drop)
                })
        }
    });

    let mut report_aggregations = Vec::with_capacity(report_aggregation_count);
    while receiver.recv_many(&mut report_aggregations, 10).await > 0 {}

    // Await the producer task to resume any panics that may have occurred, and to ensure we can
    // unwrap the aggregation job's Arc in a few lines. The only other errors that can occur
    // are: a `JoinError` indicating cancellation, which is impossible because we do not cancel
    // the task; and a `SendError`, which can only happen if this future is cancelled (in which
    // case we will not run this code at all).
    let _ = producer_task.await.map_err(|join_error| {
        if let Ok(reason) = join_error.try_into_panic() {
            panic::resume_unwind(reason);
        }
    });
    assert_eq!(report_aggregations.len(), report_aggregation_count);

    report_aggregations
}

#[cfg(feature = "test-util")]
#[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
pub mod test_util {
    use assert_matches::assert_matches;
    use axum::{Router, body::Body};
    use http::{Request, StatusCode, header};
    use janus_aggregator_core::task::test_util::Task;
    use janus_core::auth_tokens::test_util::WithAuthenticationToken;
    use janus_messages::{
        AggregationJobContinueReq, AggregationJobId, AggregationJobResp, MediaType,
    };
    use prio::codec::Encode;
    use serde_json::json;
    use tower::ServiceExt;

    use crate::aggregator::http_handlers::test_util::{decode_response_body, take_problem_details};

    async fn post_aggregation_job_continue(
        task: &Task,
        aggregation_job_id: AggregationJobId,
        request: &AggregationJobContinueReq,
        router: &Router,
    ) -> http::Response<Body> {
        let req = Request::builder()
            .method("POST")
            .uri(
                task.aggregation_job_uri(aggregation_job_id, None)
                    .unwrap()
                    .path(),
            )
            .with_authentication_token(task.aggregator_auth_token())
            .header(header::CONTENT_TYPE, AggregationJobContinueReq::MEDIA_TYPE)
            .body(Body::from(request.get_encoded().unwrap()))
            .unwrap();
        router.clone().oneshot(req).await.unwrap()
    }

    pub async fn post_aggregation_job_continue_and_decode(
        task: &Task,
        aggregation_job_id: AggregationJobId,
        request: &AggregationJobContinueReq,
        router: &Router,
    ) -> Option<AggregationJobResp> {
        let mut response =
            post_aggregation_job_continue(task, aggregation_job_id, request, router).await;

        let length: Option<usize> = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(|v| v.to_str().unwrap().parse().unwrap());

        if length.is_some_and(|l| l > 0) {
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                AggregationJobResp::MEDIA_TYPE,
            );
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            Some(decode_response_body::<AggregationJobResp>(&mut response).await)
        } else {
            let expected_location = format!(
                "/tasks/{}/aggregation_jobs/{}?step={}",
                task.id(),
                aggregation_job_id,
                request.step(),
            );
            assert_eq!(
                response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "2",
            );
            assert_eq!(
                response
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                expected_location,
            );
            assert_eq!(response.status(), StatusCode::OK);
            None
        }
    }

    pub async fn post_aggregation_job_continue_expecting_status(
        task: &Task,
        aggregation_job_id: AggregationJobId,
        request: &AggregationJobContinueReq,
        router: &Router,
        want_status: StatusCode,
    ) -> http::Response<Body> {
        let response =
            post_aggregation_job_continue(task, aggregation_job_id, request, router).await;

        assert_eq!(want_status, response.status());

        response
    }

    pub async fn post_aggregation_job_continue_expecting_error(
        task: &Task,
        aggregation_job_id: AggregationJobId,
        request: &AggregationJobContinueReq,
        router: &Router,
        want_status: StatusCode,
        want_error_type: &str,
        want_error_title: &str,
        want_detail: Option<&str>,
        want_aggregation_job_id: Option<AggregationJobId>,
    ) {
        let mut response = post_aggregation_job_continue_expecting_status(
            task,
            aggregation_job_id,
            request,
            router,
            want_status,
        )
        .await;

        let mut expected_problem_details = json!({
            "status": want_status.as_u16(),
            "type": want_error_type,
            "title": want_error_title,
            "taskid": format!("{}", task.id()),
        });

        assert_matches!(expected_problem_details, serde_json::Value::Object(ref mut map) => {
            if let Some(job_id) = want_aggregation_job_id {
                map.insert("aggregation_job_id".into(), job_id.to_string().into());
            }

            if let Some(detail) = want_detail {
                map.insert("detail".into(), detail.to_string().into());
            }
        });

        assert_eq!(
            take_problem_details(&mut response).await,
            expected_problem_details,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{Router, body::Body};
    use http::{Request, StatusCode};
    use janus_aggregator_core::{
        datastore::{
            Datastore,
            models::{
                AggregationJobDatastoreId, AggregationJobState, ReportAggregation,
                ReportAggregationState, UnwrittenAggregationJob,
            },
            test_util::{EphemeralDatastore, ephemeral_datastore},
        },
        task::{
            AggregationMode, BatchMode,
            test_util::{Task, TaskBuilder},
        },
        test_util::noop_meter,
    };
    use janus_core::{
        auth_tokens::test_util::WithAuthenticationToken,
        test_util::{install_test_trace_subscriber, runtime::TestRuntime},
        time::MockClock,
        vdaf::VdafInstance,
    };
    use janus_messages::{
        AggregationJobContinueReq, AggregationJobId, AggregationJobInitializeReq,
        AggregationJobResp, AggregationJobStep, Interval, Role, VerifyContinue, VerifyResp,
        VerifyStepResult, batch_mode::TimeInterval,
    };
    use prio::{
        codec::Encode as _,
        vdaf::{Aggregator, dummy},
    };
    use rand::random;
    use serde_json::json;
    use tower::ServiceExt;

    use crate::aggregator::{
        aggregation_job_continue::test_util::{
            post_aggregation_job_continue_and_decode,
            post_aggregation_job_continue_expecting_error,
            post_aggregation_job_continue_expecting_status,
        },
        aggregation_job_init::test_util::{VerifyInitGenerator, post_aggregation_job_init},
        http_handlers::{
            AggregatorHandlerBuilder,
            test_util::{HttpHandlerTest, take_problem_details},
        },
        test_util::default_aggregator_config,
    };

    struct AggregationJobContinueTestCase<
        const VERIFY_KEY_LENGTH: usize,
        V: Aggregator<VERIFY_KEY_LENGTH, 16>,
    > {
        task: Task,
        datastore: Arc<Datastore>,
        verify_init_generator: VerifyInitGenerator<VERIFY_KEY_LENGTH, V>,
        aggregation_job_id: AggregationJobId,
        aggregation_job_datastore_id: AggregationJobDatastoreId,
        aggregation_parameter: V::AggregationParam,
        first_continue_request: AggregationJobContinueReq,
        first_continue_response: Option<AggregationJobResp>,
        router: Router,
        _ephemeral_datastore: EphemeralDatastore,
    }

    /// Set up a helper with an aggregation job in step 0
    #[allow(clippy::unit_arg)]
    async fn setup_aggregation_job_continue_test() -> AggregationJobContinueTestCase<0, dummy::Vdaf>
    {
        // Set up datastore & request.
        install_test_trace_subscriber();

        let helper_aggregation_job_id = random();
        let task = TaskBuilder::new(
            BatchMode::TimeInterval,
            AggregationMode::Synchronous,
            VdafInstance::Fake { rounds: 2 },
        )
        .build();
        let helper_task = task.helper_view().unwrap();
        let clock = MockClock::default();
        let ephemeral_datastore = ephemeral_datastore().await;
        let meter = noop_meter();
        let datastore = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);
        let keypair = datastore.put_hpke_key().await.unwrap();

        let aggregation_parameter = dummy::AggregationParam(7);
        let verify_init_generator = VerifyInitGenerator::new(
            clock.clone(),
            helper_task.clone(),
            keypair.config().clone(),
            dummy::Vdaf::new(2),
            aggregation_parameter,
        );

        let (verify_init, transcript) = verify_init_generator.next(&13);

        let aggregation_job_datastore_id = datastore
            .run_unnamed_tx(|tx| {
                let helper_task = helper_task.clone();
                let verify_init = verify_init.clone();
                let transcript = transcript.clone();

                Box::pin(async move {
                    tx.put_aggregator_task(&helper_task).await.unwrap();
                    tx.put_scrubbed_report(
                        helper_task.id(),
                        verify_init.report_share().metadata().id(),
                        verify_init.report_share().metadata().time(),
                    )
                    .await
                    .unwrap();

                    let aggregation_job_datastore_id = tx
                        .put_aggregation_job(
                            &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                                *helper_task.id(),
                                aggregation_parameter,
                                (),
                                Interval::new(
                                    *verify_init.report_share().metadata().time(),
                                    janus_messages::Duration::ONE,
                                )
                                .unwrap(),
                                AggregationJobState::Active {
                                    helper_aggregation_job_id,
                                },
                                AggregationJobStep::from(0),
                            ),
                        )
                        .await
                        .unwrap();

                    tx.put_report_aggregation::<0, dummy::Vdaf>(&ReportAggregation::new(
                        *helper_task.id(),
                        aggregation_job_datastore_id,
                        *verify_init.report_share().metadata().id(),
                        *verify_init.report_share().metadata().time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: *transcript.helper_verify_transitions[0].verify_state(),
                        },
                    ))
                    .await
                    .unwrap();

                    Ok(aggregation_job_datastore_id)
                })
            })
            .await
            .unwrap();

        let first_continue_request = AggregationJobContinueReq::new(
            AggregationJobStep::from(1),
            Vec::from([VerifyContinue::new(
                *verify_init.report_share().metadata().id(),
                transcript.leader_verify_transitions[1]
                    .message()
                    .unwrap()
                    .clone(),
            )]),
        );

        // Create aggregator router.
        let builder = AggregatorHandlerBuilder::new(
            Arc::clone(&datastore),
            TestRuntime::default(),
            &meter,
            default_aggregator_config(),
        )
        .await
        .unwrap();
        let router = builder.build_axum_router(None);

        AggregationJobContinueTestCase {
            task,
            datastore,
            verify_init_generator,
            aggregation_job_id: helper_aggregation_job_id,
            aggregation_job_datastore_id,
            aggregation_parameter,
            first_continue_request,
            first_continue_response: None,
            router,
            _ephemeral_datastore: ephemeral_datastore,
        }
    }

    /// Set up a helper with an aggregation job in step 1.
    #[allow(clippy::unit_arg)]
    async fn setup_aggregation_job_continue_step_recovery_test()
    -> AggregationJobContinueTestCase<0, dummy::Vdaf> {
        let mut test_case = setup_aggregation_job_continue_test().await;

        let first_continue_response = post_aggregation_job_continue_and_decode(
            &test_case.task,
            test_case.aggregation_job_id,
            &test_case.first_continue_request,
            &test_case.router,
        )
        .await;

        // Validate response.
        assert_eq!(
            first_continue_response,
            Some(AggregationJobResp {
                verify_resps: test_case
                    .first_continue_request
                    .verify_continues()
                    .iter()
                    .map(|step| VerifyResp::new(*step.report_id(), VerifyStepResult::Finished))
                    .collect()
            })
        );

        test_case.first_continue_response = first_continue_response;
        test_case
    }

    #[tokio::test]
    async fn leader_rejects_aggregation_job_post() {
        let HttpHandlerTest {
            ephemeral_datastore: _ephemeral_datastore,
            datastore,
            router,
            ..
        } = HttpHandlerTest::new().await;

        let task = TaskBuilder::new(
            BatchMode::TimeInterval,
            AggregationMode::Synchronous,
            VdafInstance::Prio3Count,
        )
        .build();
        datastore
            .put_aggregator_task(&task.leader_view().unwrap())
            .await
            .unwrap();

        let request = AggregationJobContinueReq::new(AggregationJobStep::from(1), Vec::new());
        let aggregation_job_id = random();

        post_aggregation_job_continue_expecting_error(
            &task,
            aggregation_job_id,
            &request,
            &router,
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:ppm:dap:error:unrecognizedTask",
            "An endpoint received a message with an unknown task ID.",
            None,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn leader_rejects_aggregation_job_delete() {
        let HttpHandlerTest {
            ephemeral_datastore: _ephemeral_datastore,
            datastore,
            router,
            ..
        } = HttpHandlerTest::new().await;

        let task = TaskBuilder::new(
            BatchMode::TimeInterval,
            AggregationMode::Synchronous,
            VdafInstance::Prio3Count,
        )
        .build();
        datastore
            .put_aggregator_task(&task.leader_view().unwrap())
            .await
            .unwrap();

        let aggregation_job_id: AggregationJobId = random();

        let req = Request::delete(
            task.aggregation_job_uri(aggregation_job_id, None)
                .unwrap()
                .path(),
        )
        .with_authentication_token(task.aggregator_auth_token())
        .body(Body::empty())
        .unwrap();
        let mut response = router.clone().oneshot(req).await.unwrap();

        assert_eq!(
            take_problem_details(&mut response).await,
            json!({
                "status": StatusCode::BAD_REQUEST.as_u16(),
                "type": "urn:ietf:params:ppm:dap:error:unrecognizedTask",
                "title": "An endpoint received a message with an unknown task ID.",
                "taskid": format!("{}", task.id()),
            })
        );
    }

    #[tokio::test]
    async fn aggregation_job_continue_step_zero() {
        let test_case = setup_aggregation_job_continue_test().await;

        // The job is initialized into step 0 but has never been continued. Send a continue request
        // to advance to step 0. Should be rejected because that is an illegal transition.
        let step_zero_request = AggregationJobContinueReq::new(
            AggregationJobStep::from(0),
            test_case.first_continue_request.verify_continues().to_vec(),
        );

        post_aggregation_job_continue_expecting_error(
            &test_case.task,
            test_case.aggregation_job_id,
            &step_zero_request,
            &test_case.router,
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:ppm:dap:error:invalidMessage",
            "The message type for a response was incorrect or the payload was malformed.",
            Some("aggregation job cannot be advanced to step 0"),
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn aggregation_job_continue_step_recovery_replay_request() {
        let test_case = setup_aggregation_job_continue_step_recovery_test().await;

        // Re-send the request, simulating the leader crashing and losing the helper's response. The
        // helper should send back the exact same response.
        let second_continue_resp = post_aggregation_job_continue_and_decode(
            &test_case.task,
            test_case.aggregation_job_id,
            &test_case.first_continue_request,
            &test_case.router,
        )
        .await;
        assert_eq!(
            Some(test_case.first_continue_response.unwrap()),
            second_continue_resp
        );
    }

    #[tokio::test]
    #[allow(clippy::unit_arg)]
    async fn aggregation_job_continue_step_recovery_mutate_continue_request() {
        let test_case = setup_aggregation_job_continue_step_recovery_test().await;

        let (unrelated_verify_init, unrelated_transcript) =
            test_case.verify_init_generator.next(&13);

        let (before_aggregation_job, before_report_aggregations) = test_case
            .datastore
            .run_unnamed_tx(|tx| {
                let task_id = *test_case.task.id();
                let unrelated_verify_init = unrelated_verify_init.clone();
                let aggregation_job_datastore_id = test_case.aggregation_job_datastore_id;

                Box::pin(async move {
                    tx.put_scrubbed_report(
                        &task_id,
                        unrelated_verify_init.report_share().metadata().id(),
                        unrelated_verify_init.report_share().metadata().time(),
                    )
                    .await
                    .unwrap();

                    let aggregation_job = tx
                        .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap();

                    let report_aggregations = tx
                        .get_report_aggregations_for_aggregation_job::<0, dummy::Vdaf>(
                            &dummy::Vdaf::new(2),
                            &Role::Helper,
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap();

                    Ok((aggregation_job, report_aggregations))
                })
            })
            .await
            .unwrap();

        // Send another continue request for the same aggregation job, but with a different report
        // ID.
        let modified_request = AggregationJobContinueReq::new(
            test_case.first_continue_request.step(),
            Vec::from([VerifyContinue::new(
                *unrelated_verify_init.report_share().metadata().id(),
                unrelated_transcript.leader_verify_transitions[1]
                    .message()
                    .unwrap()
                    .clone(),
            )]),
        );

        let _ = post_aggregation_job_continue_expecting_status(
            &test_case.task,
            test_case.aggregation_job_id,
            &modified_request,
            &test_case.router,
            StatusCode::CONFLICT,
        )
        .await;

        // Make sure the state of the aggregation job and report aggregations has not changed
        let (after_aggregation_job, after_report_aggregations) = test_case
            .datastore
            .run_unnamed_tx(|tx| {
                let (task_id, aggregation_job_datastore_id) =
                    (*test_case.task.id(), test_case.aggregation_job_datastore_id);
                Box::pin(async move {
                    let aggregation_job = tx
                        .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap();

                    let report_aggregations = tx
                        .get_report_aggregations_for_aggregation_job::<0, dummy::Vdaf>(
                            &dummy::Vdaf::new(2),
                            &Role::Helper,
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap();

                    Ok((aggregation_job, report_aggregations))
                })
            })
            .await
            .unwrap();

        assert_eq!(before_aggregation_job, after_aggregation_job);
        assert_eq!(before_report_aggregations, after_report_aggregations);
    }

    #[tokio::test]
    async fn aggregation_job_continue_step_recovery_past_step() {
        let test_case = setup_aggregation_job_continue_step_recovery_test().await;

        test_case
            .datastore
            .run_unnamed_tx(|tx| {
                let (task_id, aggregation_job_datastore_id) =
                    (*test_case.task.id(), test_case.aggregation_job_datastore_id);
                Box::pin(async move {
                    let aggregation_job = tx
                        .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap()
                        .unwrap()
                        .with_step(AggregationJobStep::from(2));

                    tx.update_aggregation_job(&aggregation_job).await.unwrap();

                    Ok(())
                })
            })
            .await
            .unwrap();

        // Send another request for a step that the helper is past. Should fail.
        let past_step_request = AggregationJobContinueReq::new(
            AggregationJobStep::from(1),
            test_case.first_continue_request.verify_continues().to_vec(),
        );

        post_aggregation_job_continue_expecting_error(
            &test_case.task,
            test_case.aggregation_job_id,
            &past_step_request,
            &test_case.router,
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:ppm:dap:error:stepMismatch",
            "The leader and helper are not on the same step of VDAF verification.",
            None,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn aggregation_job_continue_step_recovery_future_step() {
        let test_case = setup_aggregation_job_continue_step_recovery_test().await;

        // Send another request for a step too far past the helper's step. Should fail because the
        // helper isn't on that step.
        let future_step_request = AggregationJobContinueReq::new(
            AggregationJobStep::from(17),
            test_case.first_continue_request.verify_continues().to_vec(),
        );

        post_aggregation_job_continue_expecting_error(
            &test_case.task,
            test_case.aggregation_job_id,
            &future_step_request,
            &test_case.router,
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:ppm:dap:error:stepMismatch",
            "The leader and helper are not on the same step of VDAF verification.",
            None,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn aggregation_job_deletion() {
        let test_case = setup_aggregation_job_continue_test().await;

        // Delete the aggregation job. This should be idempotent.
        for _ in 0..2 {
            let req = Request::delete(
                test_case
                    .task
                    .aggregation_job_uri(test_case.aggregation_job_id, None)
                    .unwrap()
                    .path(),
            )
            .with_authentication_token(test_case.task.aggregator_auth_token())
            .body(Body::empty())
            .unwrap();
            let response = test_case.router.clone().oneshot(req).await.unwrap();

            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        test_case
            .datastore
            .run_unnamed_tx(|tx| {
                let (task_id, aggregation_job_datastore_id) =
                    (*test_case.task.id(), test_case.aggregation_job_datastore_id);
                Box::pin(async move {
                    let aggregation_job = tx
                        .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                            &task_id,
                            aggregation_job_datastore_id,
                        )
                        .await
                        .unwrap()
                        .unwrap();

                    assert!(aggregation_job.state().deleted());

                    Ok(())
                })
            })
            .await
            .unwrap();

        // Subsequent attempts to initialize the job should fail.
        let (verify_init_msg, _) = test_case.verify_init_generator.next(&13);
        let init_req = AggregationJobInitializeReq::new(
            0,
            test_case.aggregation_parameter.get_encoded().unwrap(),
            Vec::new(),
            Vec::from([verify_init_msg]),
        );
        let mut response =
            post_aggregation_job_init(&test_case.task, &init_req, &test_case.router).await;

        assert_eq!(
            take_problem_details(&mut response).await,
            json!({
                "status": StatusCode::GONE.as_u16(),
                "type": "https://docs.divviup.org/references/janus-errors#aggregation-job-deleted",
                "title": "The aggregation job has been deleted.",
                "taskid": format!("{}", test_case.task.id()),
                "aggregation_job_id": format!("{}", test_case.aggregation_job_id),
            })
        );

        // Subsequent attempts to continue the job should fail.
        post_aggregation_job_continue_expecting_error(
            &test_case.task,
            test_case.aggregation_job_id,
            &test_case.first_continue_request,
            &test_case.router,
            StatusCode::GONE,
            "https://docs.divviup.org/references/janus-errors#aggregation-job-deleted",
            "The aggregation job has been deleted.",
            None,
            Some(test_case.aggregation_job_id),
        )
        .await;
    }
}
