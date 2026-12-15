use http::StatusCode;
use janus_aggregator_core::task::AggregationMode;
use janus_messages::{AggregationJobResp, AggregationJobStep, Role, VerifyResp, VerifyStepResult};

use crate::aggregator::{
    aggregation_job_init::test_util::{AggregationJobInitTestCase, AggregationJobTestInitialState},
    http_handlers::test_util::take_response_body,
};

#[tokio::test]
async fn ready() {
    let test_case = AggregationJobInitTestCase::builder()
        .with_aggregation_job_state(AggregationJobTestInitialState::AwaitingRequest)
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    let aggregation_job_resp = test_case
        .get_aggregation_job_and_decode(Some(AggregationJobStep::from(0)))
        .await;
    assert_eq!(
        aggregation_job_resp,
        AggregationJobResp {
            verify_resps: test_case
                .generated_reports
                .iter()
                .map(|(verify_init, transcript)| {
                    VerifyResp::new(
                        *verify_init.report_share().metadata().id(),
                        VerifyStepResult::Continue {
                            message: transcript.helper_verify_transitions[0]
                                .message()
                                .unwrap()
                                .clone(),
                        },
                    )
                })
                .collect()
        }
    );
}

#[tokio::test]
async fn unready() {
    let test_case = AggregationJobInitTestCase::builder()
        .with_aggregation_job_state(AggregationJobTestInitialState::Active)
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    let mut response = test_case
        .get_aggregation_job(Some(AggregationJobStep::from(0)))
        .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(take_response_body(&mut response).await, b"");
}

#[tokio::test]
async fn wrong_step() {
    // Job is on step 0, so getting ?step=1 should fail
    let test_case = AggregationJobInitTestCase::builder()
        .with_aggregation_job_state(AggregationJobTestInitialState::AwaitingRequest)
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    let response = test_case
        .get_aggregation_job(Some(AggregationJobStep::from(1)))
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn missing_step() {
    // Omitting step is a bad request
    let test_case = AggregationJobInitTestCase::builder()
        .with_aggregation_job_state(AggregationJobTestInitialState::AwaitingRequest)
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    let response = test_case.get_aggregation_job(None).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sync() {
    // Getting aggregation jobs is not supported in synchronous mode
    let test_case = AggregationJobInitTestCase::builder()
        .with_aggregation_job_state(AggregationJobTestInitialState::AwaitingRequest)
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Synchronous)
        })
        .build()
        .await;

    let response = test_case
        .get_aggregation_job(Some(AggregationJobStep::from(0)))
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn leader() {
    // Leader doesn't have aggregation job endpoints
    let test_case = AggregationJobInitTestCase::builder()
        .with_aggregation_job_state(AggregationJobTestInitialState::AwaitingRequest)
        .with_role(Role::Leader)
        .build_task(|task_builder| {
            task_builder.with_helper_aggregation_mode(AggregationMode::Asynchronous)
        })
        .build()
        .await;

    let response = test_case
        .get_aggregation_job(Some(AggregationJobStep::from(0)))
        .await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
