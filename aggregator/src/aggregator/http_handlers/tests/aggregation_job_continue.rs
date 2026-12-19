use std::sync::Arc;

use assert_matches::assert_matches;
use futures::future::try_join_all;
use http::StatusCode;
use janus_aggregator_core::{
    batch_mode::CollectableBatchMode,
    datastore::{
        models::{
            AggregationJob, AggregationJobState, BatchAggregation, BatchAggregationState,
            ReportAggregation, ReportAggregationState, UnwrittenAggregationJob,
            UnwrittenReportAggregation, merge_batch_aggregations_by_batch,
        },
        task_counters::TaskAggregationCounter,
    },
    task::{AggregationMode, BatchMode, VerifyKey, test_util::TaskBuilder},
};
use janus_core::{
    report_id::ReportIdChecksumExt,
    test_util::run_vdaf,
    time::{Clock, DateTimeExt, IntervalExt, MockClock, TimeExt},
    vdaf::VdafInstance,
};
use janus_messages::{
    AggregationJobContinueReq, AggregationJobResp, AggregationJobStep, Duration, Interval,
    ReportError, ReportId, ReportIdChecksum, ReportMetadata, Role, Time, TimePrecision,
    VerifyContinue, VerifyResp, VerifyStepResult, batch_mode::TimeInterval,
};
use prio::{
    topology::ping_pong::PingPongMessage,
    vdaf::{Aggregator, dummy},
};
use rand::random;

use crate::aggregator::{
    BatchAggregationsIterator,
    aggregation_job_continue::test_util::{
        post_aggregation_job_continue_and_decode, post_aggregation_job_continue_expecting_error,
    },
    http_handlers::test_util::HttpHandlerTest,
    test_util::{
        BATCH_AGGREGATION_SHARD_COUNT, assert_task_aggregation_counter,
        generate_helper_report_share,
    },
};

#[tokio::test]
async fn aggregate_continue_sync() {
    let HttpHandlerTest {
        clock,
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        hpke_keypair: hpke_key,
        ..
    } = HttpHandlerTest::new().await;

    let time_precision = TimePrecision::from_seconds(10);
    let helper_aggregation_job_id = random();
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();

    let vdaf = Arc::new(dummy::Vdaf::new(2));
    let verify_key: VerifyKey<0> = task.vdaf_verify_key().unwrap();
    let measurement = 13;
    let aggregation_param = dummy::AggregationParam(7);

    // report_share_0 is a "happy path" report.
    let report_metadata_0 = ReportMetadata::new(
        random(),
        clock.now().to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_0 = run_vdaf(
        vdaf.as_ref(),
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_0.id(),
        &measurement,
    );
    let helper_verify_state_0 = transcript_0.helper_verify_transitions[0].verify_state();
    let leader_verify_message_0 = transcript_0.leader_verify_transitions[1].message().unwrap();
    let report_share_0 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_0.clone(),
        hpke_key.config(),
        &transcript_0.public_share,
        Vec::new(),
        &transcript_0.helper_input_share,
    );

    // report_share_1 is omitted by the leader's request.
    let report_metadata_1 = ReportMetadata::new(
        random(),
        clock.now().to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_1 = run_vdaf(
        vdaf.as_ref(),
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_1.id(),
        &measurement,
    );

    let helper_verify_state_1 = transcript_1.helper_verify_transitions[0].verify_state();
    let report_share_1 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_1.clone(),
        hpke_key.config(),
        &transcript_1.public_share,
        Vec::new(),
        &transcript_1.helper_input_share,
    );

    // report_share_2 falls into a batch that has already been collected.
    let past_clock = MockClock::new(task.time_precision().as_seconds() / 2);
    let report_metadata_2 = ReportMetadata::new(
        random(),
        past_clock.now().to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_2 = run_vdaf(
        vdaf.as_ref(),
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_2.id(),
        &measurement,
    );
    let helper_verify_state_2 = transcript_2.helper_verify_transitions[0].verify_state();
    let leader_verify_message_2 = transcript_2.leader_verify_transitions[1].message().unwrap();
    let report_share_2 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_2.clone(),
        hpke_key.config(),
        &transcript_2.public_share,
        Vec::new(),
        &transcript_2.helper_input_share,
    );

    let aggregation_job_datastore_id = datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_share_0 = report_share_0.clone();
            let report_share_1 = report_share_1.clone();
            let report_share_2 = report_share_2.clone();
            let helper_verify_state_0 = *helper_verify_state_0;
            let helper_verify_state_1 = *helper_verify_state_1;
            let helper_verify_state_2 = *helper_verify_state_2;
            let report_metadata_0 = report_metadata_0.clone();
            let report_metadata_1 = report_metadata_1.clone();
            let report_metadata_2 = report_metadata_2.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();

                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_0.metadata().id(),
                    report_share_0.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_1.metadata().id(),
                    report_share_1.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_2.metadata().id(),
                    report_share_2.metadata().time(),
                )
                .await
                .unwrap();

                let aggregation_job_datastore_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::AwaitingRequest {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();

                tx.put_report_aggregation::<0, dummy::Vdaf>(
                    aggregation_job_datastore_id,
                    &UnwrittenReportAggregation::new(
                        *helper_task.id(),
                        *report_metadata_0.id(),
                        *report_metadata_0.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_0,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation::<0, dummy::Vdaf>(
                    aggregation_job_datastore_id,
                    &UnwrittenReportAggregation::new(
                        *helper_task.id(),
                        *report_metadata_1.id(),
                        *report_metadata_1.time(),
                        1,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_1,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation::<0, dummy::Vdaf>(
                    aggregation_job_datastore_id,
                    &UnwrittenReportAggregation::new(
                        *helper_task.id(),
                        *report_metadata_2.id(),
                        *report_metadata_2.time(),
                        2,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_2,
                        },
                    ),
                )
                .await
                .unwrap();

                // Write collected batch aggregations for the interval that report_share_2 falls
                // into, which will cause it to fail to prepare.
                try_join_all(
                    BatchAggregationsIterator::<0, TimeInterval, dummy::Vdaf>::new(
                        &helper_task,
                        BATCH_AGGREGATION_SHARD_COUNT,
                        &Interval::minimal(Time::from_seconds_since_epoch(
                            0,
                            helper_task.time_precision(),
                        ))
                        .unwrap(),
                        &aggregation_param,
                        [],
                    )
                    .collect::<Vec<_>>()
                    .iter()
                    .map(|(ba, _)| tx.put_batch_aggregation(ba)),
                )
                .await
                .unwrap();

                Ok(aggregation_job_datastore_id)
            })
        })
        .await
        .unwrap();

    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([
            VerifyContinue::new(*report_metadata_0.id(), leader_verify_message_0.clone()),
            VerifyContinue::new(*report_metadata_2.id(), leader_verify_message_2.clone()),
        ]),
    );

    // Send request, and parse response.
    let aggregate_resp = post_aggregation_job_continue_and_decode(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
    )
    .await;

    // Validate response.
    assert_eq!(
        aggregate_resp,
        Some(AggregationJobResp {
            verify_resps: Vec::from([
                VerifyResp::new(*report_metadata_0.id(), VerifyStepResult::Finished),
                VerifyResp::new(
                    *report_metadata_2.id(),
                    VerifyStepResult::Reject(ReportError::BatchCollected),
                )
            ])
        })
    );

    // Validate datastore.
    let (aggregation_job, report_aggregations) = datastore
        .run_unnamed_tx(|tx| {
            let (vdaf, task) = (Arc::clone(&vdaf), task.clone());
            Box::pin(async move {
                let aggregation_job = tx
                    .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                        task.id(),
                        aggregation_job_datastore_id,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let report_aggregations = tx
                    .get_report_aggregations_for_aggregation_job(
                        vdaf.as_ref(),
                        &Role::Helper,
                        task.id(),
                        aggregation_job_datastore_id,
                    )
                    .await
                    .unwrap();
                Ok((aggregation_job, report_aggregations))
            })
        })
        .await
        .unwrap();

    assert_eq!(
        aggregation_job,
        AggregationJob::new(
            aggregation_job_datastore_id,
            *task.id(),
            aggregation_param,
            (),
            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(helper_aggregation_job_id),
            },
            AggregationJobStep::from(1),
        )
        .with_last_request_hash(aggregation_job.last_request_hash().unwrap())
    );
    assert_eq!(
        report_aggregations,
        Vec::from([
            ReportAggregation::new(
                *task.id(),
                aggregation_job_datastore_id,
                *report_metadata_0.id(),
                *report_metadata_0.time(),
                0,
                Some(VerifyResp::new(
                    *report_metadata_0.id(),
                    VerifyStepResult::Finished
                )),
                ReportAggregationState::Finished,
            ),
            ReportAggregation::new(
                *task.id(),
                aggregation_job_datastore_id,
                *report_metadata_1.id(),
                *report_metadata_1.time(),
                1,
                None,
                ReportAggregationState::Failed {
                    report_error: ReportError::ReportDropped
                },
            ),
            ReportAggregation::new(
                *task.id(),
                aggregation_job_datastore_id,
                *report_metadata_2.id(),
                *report_metadata_2.time(),
                2,
                Some(VerifyResp::new(
                    *report_metadata_2.id(),
                    VerifyStepResult::Reject(ReportError::BatchCollected)
                )),
                ReportAggregationState::Failed {
                    report_error: ReportError::BatchCollected
                },
            )
        ])
    );

    assert_task_aggregation_counter(
        &datastore,
        *task.id(),
        TaskAggregationCounter::default().with_success(1),
    )
    .await;
}

#[tokio::test]
async fn aggregate_continue_async() {
    let HttpHandlerTest {
        clock,
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        hpke_keypair: hpke_key,
        ..
    } = HttpHandlerTest::new().await;

    let helper_aggregation_job_id = random();
    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Asynchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();

    let vdaf = Arc::new(dummy::Vdaf::new(2));
    let verify_key: VerifyKey<0> = task.vdaf_verify_key().unwrap();
    let measurement = 13;
    let aggregation_param = dummy::AggregationParam(7);

    // report_share_0 is a "happy path" report.
    let report_metadata_0 = ReportMetadata::new(
        random(),
        clock.now().to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_0 = run_vdaf(
        vdaf.as_ref(),
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_0.id(),
        &measurement,
    );
    let helper_verify_state_0 = transcript_0.helper_verify_transitions[0].verify_state();
    let leader_verify_message_0 = transcript_0.leader_verify_transitions[1].message().unwrap();
    let report_share_0 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_0.clone(),
        hpke_key.config(),
        &transcript_0.public_share,
        Vec::new(),
        &transcript_0.helper_input_share,
    );

    // report_share_1 is omitted by the leader's request.
    let report_metadata_1 = ReportMetadata::new(
        random(),
        clock.now().to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_1 = run_vdaf(
        vdaf.as_ref(),
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_1.id(),
        &measurement,
    );

    let helper_verify_state_1 = transcript_1.helper_verify_transitions[0].verify_state();
    let report_share_1 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_1.clone(),
        hpke_key.config(),
        &transcript_1.public_share,
        Vec::new(),
        &transcript_1.helper_input_share,
    );

    let aggregation_job_datastore_id = datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_share_0 = report_share_0.clone();
            let report_share_1 = report_share_1.clone();
            let helper_verify_state_0 = *helper_verify_state_0;
            let helper_verify_state_1 = *helper_verify_state_1;
            let report_metadata_0 = report_metadata_0.clone();
            let report_metadata_1 = report_metadata_1.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();

                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_0.metadata().id(),
                    report_share_0.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_1.metadata().id(),
                    report_share_1.metadata().time(),
                )
                .await
                .unwrap();

                let aggregation_job_datastore_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::AwaitingRequest {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();

                tx.put_report_aggregation::<0, dummy::Vdaf>(
                    aggregation_job_datastore_id,
                    &UnwrittenReportAggregation::new(
                        *helper_task.id(),
                        *report_metadata_0.id(),
                        *report_metadata_0.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_0,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation::<0, dummy::Vdaf>(
                    aggregation_job_datastore_id,
                    &UnwrittenReportAggregation::new(
                        *helper_task.id(),
                        *report_metadata_1.id(),
                        *report_metadata_1.time(),
                        1,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_1,
                        },
                    ),
                )
                .await
                .unwrap();

                Ok(aggregation_job_datastore_id)
            })
        })
        .await
        .unwrap();

    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([VerifyContinue::new(
            *report_metadata_0.id(),
            leader_verify_message_0.clone(),
        )]),
    );

    // Send request, and parse response.
    let aggregate_resp = post_aggregation_job_continue_and_decode(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
    )
    .await;

    // Validate response was empty.
    assert!(aggregate_resp.is_none());

    // Validate datastore.
    let (aggregation_job, report_aggregations) = datastore
        .run_unnamed_tx(|tx| {
            let (vdaf, task) = (Arc::clone(&vdaf), task.clone());
            Box::pin(async move {
                let aggregation_job = tx
                    .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                        task.id(),
                        aggregation_job_datastore_id,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let report_aggregations = tx
                    .get_report_aggregations_for_aggregation_job(
                        vdaf.as_ref(),
                        &Role::Helper,
                        task.id(),
                        aggregation_job_datastore_id,
                    )
                    .await
                    .unwrap();
                Ok((aggregation_job, report_aggregations))
            })
        })
        .await
        .unwrap();

    assert_eq!(
        aggregation_job,
        AggregationJob::new(
            aggregation_job_datastore_id,
            *task.id(),
            aggregation_param,
            (),
            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
            AggregationJobState::Active {
                helper_aggregation_job_id
            },
            AggregationJobStep::from(1),
        )
        .with_last_request_hash(aggregation_job.last_request_hash().unwrap())
    );
    assert_eq!(
        report_aggregations,
        Vec::from([
            ReportAggregation::new(
                *task.id(),
                aggregation_job_datastore_id,
                *report_metadata_0.id(),
                *report_metadata_0.time(),
                0,
                None,
                ReportAggregationState::HelperContinueProcessing {
                    verify_state: *helper_verify_state_0,
                    verify_continue: VerifyContinue::new(
                        *report_metadata_0.id(),
                        leader_verify_message_0.clone()
                    ),
                },
            ),
            ReportAggregation::new(
                *task.id(),
                aggregation_job_datastore_id,
                *report_metadata_1.id(),
                *report_metadata_1.time(),
                1,
                None,
                ReportAggregationState::Failed {
                    report_error: ReportError::ReportDropped
                },
            ),
        ])
    );

    assert_task_aggregation_counter(&datastore, *task.id(), TaskAggregationCounter::default())
        .await;
}

#[tokio::test]
async fn aggregate_continue_accumulate_batch_aggregation() {
    let HttpHandlerTest {
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        hpke_keypair: hpke_key,
        ..
    } = HttpHandlerTest::new().await;

    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();
    let aggregation_job_id_0 = random();
    let aggregation_job_id_1 = random();
    let first_batch_interval_clock = MockClock::default();
    let second_batch_interval_clock = MockClock::new(
        first_batch_interval_clock
            .now()
            .to_time(task.time_precision())
            .add_duration(&Duration::ONE)
            .unwrap()
            .as_seconds_since_epoch(&time_precision),
    );

    let vdaf = dummy::Vdaf::new(2);
    let verify_key: VerifyKey<0> = task.vdaf_verify_key().unwrap();
    let measurement = 13;
    let aggregation_param = dummy::AggregationParam(7);

    // report_share_0 is a "happy path" report.
    let report_time_0 = first_batch_interval_clock
        .now()
        .to_time(task.time_precision());
    let report_metadata_0 = ReportMetadata::new(random(), report_time_0, Vec::new());
    let transcript_0 = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_0.id(),
        &measurement,
    );
    let helper_verify_state_0 = transcript_0.helper_verify_transitions[0].verify_state();
    let ping_pong_leader_message_0 = transcript_0.leader_verify_transitions[1].message().unwrap();
    let report_share_0 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_0.clone(),
        hpke_key.config(),
        &transcript_0.public_share,
        Vec::new(),
        &transcript_0.helper_input_share,
    );

    // report_share_1 is another "happy path" report to exercise in-memory accumulation of
    // output shares
    let report_time_1 = first_batch_interval_clock
        .now()
        .to_time(task.time_precision());
    let report_metadata_1 = ReportMetadata::new(random(), report_time_1, Vec::new());
    let transcript_1 = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_1.id(),
        &measurement,
    );
    let helper_verify_state_1 = transcript_1.helper_verify_transitions[0].verify_state();
    let ping_pong_leader_message_1 = transcript_1.leader_verify_transitions[1].message().unwrap();
    let report_share_1 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_1.clone(),
        hpke_key.config(),
        &transcript_1.public_share,
        Vec::new(),
        &transcript_1.helper_input_share,
    );

    // report_share_2 aggregates successfully, but into a distinct batch aggregation which has
    // already been collected.
    let report_metadata_2 = ReportMetadata::new(
        random(),
        second_batch_interval_clock
            .now()
            .to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_2 = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_2.id(),
        &measurement,
    );
    let helper_verify_state_2 = transcript_2.helper_verify_transitions[0].verify_state();
    let ping_pong_leader_message_2 = transcript_2.leader_verify_transitions[1].message().unwrap();
    let report_share_2 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_2.clone(),
        hpke_key.config(),
        &transcript_2.public_share,
        Vec::new(),
        &transcript_2.helper_input_share,
    );

    let first_batch_identifier = Interval::minimal(*report_metadata_0.time()).unwrap();
    let first_batch_interval = Interval::minimal(report_time_0)
        .unwrap()
        .merged_with(&report_time_1)
        .unwrap();

    let second_batch_identifier = Interval::minimal(*report_metadata_2.time()).unwrap();

    // Write collected batch aggregations for the interval that report_share_2 falls
    // into, which will cause it to fail to prepare.
    let second_batch_want_batch_aggregations: Vec<_> =
        BatchAggregationsIterator::<0, TimeInterval, dummy::Vdaf>::new(
            &helper_task,
            BATCH_AGGREGATION_SHARD_COUNT,
            &second_batch_identifier,
            &aggregation_param,
            [],
        )
        .map(|(ba, _)| {
            BatchAggregation::new(
                *ba.task_id(),
                *ba.batch_identifier(),
                *ba.aggregation_parameter(),
                ba.ord(),
                second_batch_identifier,
                ba.state().clone(),
            )
        })
        .collect();

    datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_share_0 = report_share_0.clone();
            let report_share_1 = report_share_1.clone();
            let report_share_2 = report_share_2.clone();
            let helper_verify_state_0 = *helper_verify_state_0;
            let helper_verify_state_1 = *helper_verify_state_1;
            let helper_verify_state_2 = *helper_verify_state_2;
            let report_metadata_0 = report_metadata_0.clone();
            let report_metadata_1 = report_metadata_1.clone();
            let report_metadata_2 = report_metadata_2.clone();
            let second_batch_want_batch_aggregations = second_batch_want_batch_aggregations.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();

                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_0.metadata().id(),
                    report_share_0.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_1.metadata().id(),
                    report_share_1.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_2.metadata().id(),
                    report_share_2.metadata().time(),
                )
                .await
                .unwrap();

                let job_id_0 = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id: aggregation_job_id_0,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();

                tx.put_report_aggregation(
                    job_id_0,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_0.id(),
                        *report_metadata_0.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_0,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation(
                    job_id_0,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_1.id(),
                        *report_metadata_1.time(),
                        1,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_1,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation(
                    job_id_0,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_2.id(),
                        *report_metadata_2.time(),
                        2,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_2,
                        },
                    ),
                )
                .await
                .unwrap();

                tx.put_batch_aggregation(&BatchAggregation::<0, TimeInterval, dummy::Vdaf>::new(
                    *helper_task.id(),
                    first_batch_identifier,
                    aggregation_param,
                    0,
                    first_batch_identifier,
                    BatchAggregationState::Aggregating {
                        aggregate_share: None,
                        report_count: 0,
                        checksum: ReportIdChecksum::default(),
                        aggregation_jobs_created: 2,
                        aggregation_jobs_terminated: 0,
                    },
                ))
                .await
                .unwrap();

                try_join_all(
                    second_batch_want_batch_aggregations
                        .iter()
                        .map(|ba| tx.put_batch_aggregation(ba)),
                )
                .await
                .unwrap();

                Ok(())
            })
        })
        .await
        .unwrap();

    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([
            VerifyContinue::new(*report_metadata_0.id(), ping_pong_leader_message_0.clone()),
            VerifyContinue::new(*report_metadata_1.id(), ping_pong_leader_message_1.clone()),
            VerifyContinue::new(*report_metadata_2.id(), ping_pong_leader_message_2.clone()),
        ]),
    );

    // Send request, and parse response.
    let resp =
        post_aggregation_job_continue_and_decode(&task, aggregation_job_id_0, &request, &router)
            .await;
    assert!(resp.is_some());

    // Map the batch aggregation ordinal value to 0, as it may vary due to sharding.
    let first_batch_got_batch_aggregations =
        datastore
            .run_unnamed_tx(|tx| {
                let task = helper_task.clone();
                let vdaf = vdaf.clone();

                Box::pin(async move {
                    Ok(merge_batch_aggregations_by_batch(
                        TimeInterval::get_batch_aggregations_for_collection_identifier::<
                            0,
                            dummy::Vdaf,
                        >(
                            tx,
                            task.id(),
                            &vdaf,
                            &first_batch_identifier,
                            &aggregation_param,
                        )
                        .await
                        .unwrap(),
                    ))
                })
            })
            .await
            .unwrap();

    let aggregate_share = vdaf
        .aggregate(
            &aggregation_param,
            [
                transcript_0.helper_output_share,
                transcript_1.helper_output_share,
            ],
        )
        .unwrap();
    let checksum = ReportIdChecksum::for_report_id(report_metadata_0.id())
        .updated_with(report_metadata_1.id());

    assert_eq!(
        first_batch_got_batch_aggregations,
        Vec::from([BatchAggregation::new(
            *task.id(),
            first_batch_identifier,
            aggregation_param,
            0,
            first_batch_interval,
            BatchAggregationState::Aggregating {
                aggregate_share: Some(aggregate_share),
                report_count: 2,
                checksum,
                aggregation_jobs_created: 2,
                aggregation_jobs_terminated: 1,
            },
        )])
    );

    let second_batch_got_batch_aggregations = datastore
        .run_unnamed_tx(|tx| {
            let task = helper_task.clone();
            let vdaf = vdaf.clone();

            Box::pin(async move {
                let mut got_batch_aggregations: Vec<_> =
                    TimeInterval::get_batch_aggregations_for_collection_identifier::<
                        0,
                        dummy::Vdaf,
                    >(
                        tx,
                        task.id(),
                        &vdaf,
                        &second_batch_identifier,
                        &aggregation_param,
                    )
                    .await
                    .unwrap();
                got_batch_aggregations.sort_unstable_by_key(|ba| ba.ord());
                Ok(got_batch_aggregations)
            })
        })
        .await
        .unwrap();
    assert_eq!(
        second_batch_got_batch_aggregations,
        second_batch_want_batch_aggregations
    );

    assert_task_aggregation_counter(
        &datastore,
        *task.id(),
        TaskAggregationCounter::default().with_success(2),
    )
    .await;

    // Aggregate some more reports, which should get accumulated into the batch_aggregations
    // rows created earlier.
    // report_share_3 gets aggreated into the first batch interval.
    let report_time_3 = first_batch_interval_clock
        .now()
        .to_time(task.time_precision());
    let report_metadata_3 = ReportMetadata::new(random(), report_time_3, Vec::new());
    let transcript_3 = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_3.id(),
        &measurement,
    );
    let helper_verify_state_3 = transcript_3.helper_verify_transitions[0].verify_state();
    let ping_pong_leader_message_3 = transcript_3.leader_verify_transitions[1].message().unwrap();
    let report_share_3 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_3.clone(),
        hpke_key.config(),
        &transcript_3.public_share,
        Vec::new(),
        &transcript_3.helper_input_share,
    );

    // report_share_4 gets aggregated into the second batch interval (which has already been
    // collected).
    let report_metadata_4 = ReportMetadata::new(
        random(),
        second_batch_interval_clock
            .now()
            .to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_4 = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_4.id(),
        &measurement,
    );
    let helper_verify_state_4 = transcript_4.helper_verify_transitions[0].verify_state();
    let ping_pong_leader_message_4 = transcript_4.leader_verify_transitions[1].message().unwrap();
    let report_share_4 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_4.clone(),
        hpke_key.config(),
        &transcript_4.public_share,
        Vec::new(),
        &transcript_4.helper_input_share,
    );

    // report_share_5 also gets aggregated into the second batch interval (which has already
    // been collected).
    let report_metadata_5 = ReportMetadata::new(
        random(),
        second_batch_interval_clock
            .now()
            .to_time(task.time_precision()),
        Vec::new(),
    );
    let transcript_5 = run_vdaf(
        &vdaf,
        task.id(),
        verify_key.as_bytes(),
        &aggregation_param,
        report_metadata_5.id(),
        &measurement,
    );
    let helper_verify_state_5 = transcript_5.helper_verify_transitions[0].verify_state();
    let ping_pong_leader_message_5 = transcript_5.leader_verify_transitions[1].message().unwrap();
    let report_share_5 = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata_5.clone(),
        hpke_key.config(),
        &transcript_5.public_share,
        Vec::new(),
        &transcript_5.helper_input_share,
    );

    datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_share_3 = report_share_3.clone();
            let report_share_4 = report_share_4.clone();
            let report_share_5 = report_share_5.clone();
            let helper_verify_state_3 = *helper_verify_state_3;
            let helper_verify_state_4 = *helper_verify_state_4;
            let helper_verify_state_5 = *helper_verify_state_5;
            let report_metadata_3 = report_metadata_3.clone();
            let report_metadata_4 = report_metadata_4.clone();
            let report_metadata_5 = report_metadata_5.clone();

            Box::pin(async move {
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_3.metadata().id(),
                    report_share_3.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_4.metadata().id(),
                    report_share_4.metadata().time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_share_5.metadata().id(),
                    report_share_5.metadata().time(),
                )
                .await
                .unwrap();

                let job_id_1 = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id: aggregation_job_id_1,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();

                tx.put_report_aggregation(
                    job_id_1,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_3.id(),
                        *report_metadata_3.time(),
                        3,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_3,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation(
                    job_id_1,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_4.id(),
                        *report_metadata_4.time(),
                        4,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_4,
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation(
                    job_id_1,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_5.id(),
                        *report_metadata_5.time(),
                        5,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: helper_verify_state_5,
                        },
                    ),
                )
                .await
                .unwrap();

                Ok(())
            })
        })
        .await
        .unwrap();

    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([
            VerifyContinue::new(*report_metadata_3.id(), ping_pong_leader_message_3.clone()),
            VerifyContinue::new(*report_metadata_4.id(), ping_pong_leader_message_4.clone()),
            VerifyContinue::new(*report_metadata_5.id(), ping_pong_leader_message_5.clone()),
        ]),
    );

    let resp_2 =
        post_aggregation_job_continue_and_decode(&task, aggregation_job_id_1, &request, &router)
            .await;
    assert!(resp_2.is_some());

    // Map the batch aggregation ordinal value to 0, as it may vary due to sharding, and merge
    // batch aggregations over the same interval. (the task & aggregation parameter will always
    // be the same)
    let first_batch_got_batch_aggregations =
        datastore
            .run_unnamed_tx(|tx| {
                let task = helper_task.clone();
                let vdaf = vdaf.clone();

                Box::pin(async move {
                    Ok(merge_batch_aggregations_by_batch(
                        TimeInterval::get_batch_aggregations_for_collection_identifier::<
                            0,
                            dummy::Vdaf,
                        >(
                            tx,
                            task.id(),
                            &vdaf,
                            &first_batch_identifier,
                            &aggregation_param,
                        )
                        .await
                        .unwrap(),
                    ))
                })
            })
            .await
            .unwrap();

    let first_batch_interval = first_batch_interval.merged_with(&report_time_3).unwrap();
    let first_aggregate_share = vdaf
        .aggregate(
            &aggregation_param,
            [
                &transcript_0.helper_output_share,
                &transcript_1.helper_output_share,
                &transcript_3.helper_output_share,
            ]
            .into_iter()
            .cloned(),
        )
        .unwrap();
    let first_checksum = ReportIdChecksum::for_report_id(report_metadata_0.id())
        .updated_with(report_metadata_1.id())
        .updated_with(report_metadata_3.id());

    assert_eq!(
        first_batch_got_batch_aggregations,
        Vec::from([BatchAggregation::new(
            *task.id(),
            first_batch_identifier,
            aggregation_param,
            0,
            first_batch_interval,
            BatchAggregationState::Aggregating {
                aggregate_share: Some(first_aggregate_share),
                report_count: 3,
                checksum: first_checksum,
                aggregation_jobs_created: 2,
                aggregation_jobs_terminated: 2,
            },
        )]),
    );

    let second_batch_got_batch_aggregations = datastore
        .run_unnamed_tx(|tx| {
            let task = helper_task.clone();
            let vdaf = vdaf.clone();

            Box::pin(async move {
                let mut got_batch_aggregations: Vec<_> =
                    TimeInterval::get_batch_aggregations_for_collection_identifier::<
                        0,
                        dummy::Vdaf,
                    >(
                        tx,
                        task.id(),
                        &vdaf,
                        &second_batch_identifier,
                        &aggregation_param,
                    )
                    .await
                    .unwrap();
                got_batch_aggregations.sort_unstable_by_key(|ba| ba.ord());
                Ok(got_batch_aggregations)
            })
        })
        .await
        .unwrap();
    assert_eq!(
        second_batch_got_batch_aggregations,
        second_batch_want_batch_aggregations
    );

    assert_task_aggregation_counter(
        &datastore,
        *task.id(),
        TaskAggregationCounter::default().with_success(3),
    )
    .await;
}

#[tokio::test]
async fn aggregate_continue_leader_sends_non_continue_or_finish_transition() {
    let HttpHandlerTest {
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        ..
    } = HttpHandlerTest::new().await;

    // Set up parameters.
    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();
    let report_id = random();
    let aggregation_param = dummy::AggregationParam(7);
    let transcript = run_vdaf(
        &dummy::Vdaf::new(2),
        task.id(),
        task.vdaf_verify_key().unwrap().as_bytes(),
        &aggregation_param,
        &report_id,
        &13,
    );
    let helper_aggregation_job_id = random();
    let report_metadata = ReportMetadata::new(
        ReportId::from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
        Time::from_seconds_since_epoch(54320, &TimePrecision::from_seconds(1)),
        Vec::new(),
    );

    // Setup datastore.
    datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_metadata = report_metadata.clone();
            let transcript = transcript.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_metadata.id(),
                    report_metadata.time(),
                )
                .await
                .unwrap();

                let job_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();
                tx.put_report_aggregation(
                    job_id,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata.id(),
                        *report_metadata.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: *transcript.helper_verify_transitions[0].verify_state(),
                        },
                    ),
                )
                .await
            })
        })
        .await
        .unwrap();

    // Make request.
    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([VerifyContinue::new(
            *report_metadata.id(),
            // An AggregationJobContinueReq should only ever contain Continue or Finished
            PingPongMessage::Initialize {
                verifier_share: Vec::new(),
            },
        )]),
    );

    let resp = post_aggregation_job_continue_and_decode(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
    )
    .await;
    let verify_resps =
        assert_matches!(resp, Some(AggregationJobResp{verify_resps}) => verify_resps);
    assert_eq!(verify_resps.len(), 1);
    assert_eq!(
        verify_resps[0],
        VerifyResp::new(
            *report_metadata.id(),
            VerifyStepResult::Reject(ReportError::VdafVerifyError),
        )
    );

    assert_task_aggregation_counter(
        &datastore,
        *task.id(),
        TaskAggregationCounter::default().with_vdaf_verify_error(1),
    )
    .await;
}

#[tokio::test]
async fn aggregate_continue_verify_step_fails() {
    let HttpHandlerTest {
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        hpke_keypair: hpke_key,
        ..
    } = HttpHandlerTest::new().await;

    // Set up parameters.
    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();
    let vdaf = dummy::Vdaf::new(2);
    let report_id = random();
    let aggregation_param = dummy::AggregationParam(7);
    let transcript = run_vdaf(
        &vdaf,
        task.id(),
        task.vdaf_verify_key().unwrap().as_bytes(),
        &aggregation_param,
        &report_id,
        &13,
    );
    let helper_aggregation_job_id = random();
    let report_metadata = ReportMetadata::new(
        report_id,
        Time::from_seconds_since_epoch(54320, &TimePrecision::from_seconds(1)),
        Vec::new(),
    );
    let helper_report_share = generate_helper_report_share::<dummy::Vdaf>(
        *task.id(),
        task.task_configuration(),
        report_metadata.clone(),
        hpke_key.config(),
        &transcript.public_share,
        Vec::new(),
        &transcript.helper_input_share,
    );

    // Setup datastore.
    let aggregation_job_datastore_id = datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_metadata = report_metadata.clone();
            let transcript = transcript.clone();
            let helper_report_share = helper_report_share.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    helper_report_share.metadata().id(),
                    helper_report_share.metadata().time(),
                )
                .await
                .unwrap();
                let aggregation_job_datastore_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();
                tx.put_report_aggregation(
                    aggregation_job_datastore_id,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata.id(),
                        *report_metadata.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: *transcript.helper_verify_transitions[0].verify_state(),
                        },
                    ),
                )
                .await
                .unwrap();

                Ok(aggregation_job_datastore_id)
            })
        })
        .await
        .unwrap();

    // Make request.
    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([VerifyContinue::new(
            *report_metadata.id(),
            PingPongMessage::Continue {
                verifier_message: Vec::new(),
                verifier_share: Vec::new(),
            },
        )]),
    );

    let aggregate_resp = post_aggregation_job_continue_and_decode(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
    )
    .await;
    assert_eq!(
        aggregate_resp,
        Some(AggregationJobResp {
            verify_resps: Vec::from([VerifyResp::new(
                *report_metadata.id(),
                VerifyStepResult::Reject(ReportError::VdafVerifyError),
            )])
        })
    );

    // Check datastore state.
    let (aggregation_job, report_aggregation) = datastore
        .run_unnamed_tx(|tx| {
            let (vdaf, task, report_metadata) =
                (vdaf.clone(), task.clone(), report_metadata.clone());
            Box::pin(async move {
                let aggregation_job = tx
                    .get_aggregation_job::<0, TimeInterval, dummy::Vdaf>(
                        task.id(),
                        aggregation_job_datastore_id,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let report_aggregation = tx
                    .get_report_aggregation_by_report_id(
                        &vdaf,
                        &Role::Helper,
                        task.id(),
                        aggregation_job_datastore_id,
                        report_metadata.id(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                Ok((aggregation_job, report_aggregation))
            })
        })
        .await
        .unwrap();

    assert_eq!(
        aggregation_job,
        AggregationJob::new(
            aggregation_job_datastore_id,
            *task.id(),
            aggregation_param,
            (),
            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
            AggregationJobState::Finished {
                helper_aggregation_job_id: Some(helper_aggregation_job_id),
            },
            AggregationJobStep::from(1),
        )
        .with_last_request_hash(aggregation_job.last_request_hash().unwrap())
    );
    assert_eq!(
        report_aggregation,
        ReportAggregation::new(
            *task.id(),
            aggregation_job_datastore_id,
            *report_metadata.id(),
            *report_metadata.time(),
            0,
            Some(VerifyResp::new(
                *report_metadata.id(),
                VerifyStepResult::Reject(ReportError::VdafVerifyError)
            )),
            ReportAggregationState::Failed {
                report_error: ReportError::VdafVerifyError
            },
        )
    );

    assert_task_aggregation_counter(
        &datastore,
        *task.id(),
        TaskAggregationCounter::default().with_vdaf_verify_error(1),
    )
    .await;
}

#[tokio::test]
async fn aggregate_continue_unexpected_transition() {
    let HttpHandlerTest {
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        ..
    } = HttpHandlerTest::new().await;

    // Set up parameters.
    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();
    let report_id = random();
    let aggregation_param = dummy::AggregationParam(7);
    let transcript = run_vdaf(
        &dummy::Vdaf::new(2),
        task.id(),
        task.vdaf_verify_key().unwrap().as_bytes(),
        &aggregation_param,
        &report_id,
        &13,
    );
    let helper_aggregation_job_id = random();
    let report_metadata = ReportMetadata::new(
        report_id,
        Time::from_seconds_since_epoch(54320, &TimePrecision::from_seconds(1)),
        Vec::new(),
    );

    // Setup datastore.
    datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_metadata = report_metadata.clone();
            let transcript = transcript.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_metadata.id(),
                    report_metadata.time(),
                )
                .await
                .unwrap();
                let job_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();
                tx.put_report_aggregation(
                    job_id,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata.id(),
                        *report_metadata.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: *transcript.helper_verify_transitions[0].verify_state(),
                        },
                    ),
                )
                .await
            })
        })
        .await
        .unwrap();

    // Make request.
    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([VerifyContinue::new(
            ReportId::from(
                [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1], // not the same as above
            ),
            PingPongMessage::Continue {
                verifier_message: Vec::new(),
                verifier_share: Vec::new(),
            },
        )]),
    );

    post_aggregation_job_continue_expecting_error(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
        StatusCode::BAD_REQUEST,
        "urn:ietf:params:ppm:dap:error:invalidMessage",
        "The message type for a response was incorrect or the payload was malformed.",
        Some("leader sent unexpected, duplicate, or out-of-order verify steps"),
        None,
    )
    .await;

    assert_task_aggregation_counter(&datastore, *task.id(), TaskAggregationCounter::default())
        .await;
}

#[tokio::test]
async fn aggregate_continue_out_of_order_transition() {
    let HttpHandlerTest {
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        ..
    } = HttpHandlerTest::new().await;

    // Set up parameters.
    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 2 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();
    let report_id_0 = random();
    let aggregation_param = dummy::AggregationParam(7);
    let transcript_0 = run_vdaf(
        &dummy::Vdaf::new(2),
        task.id(),
        task.vdaf_verify_key().unwrap().as_bytes(),
        &aggregation_param,
        &report_id_0,
        &13,
    );
    let report_metadata_0 = ReportMetadata::new(
        report_id_0,
        Time::from_seconds_since_epoch(54320, &TimePrecision::from_seconds(1)),
        Vec::new(),
    );
    let report_id_1 = random();
    let transcript_1 = run_vdaf(
        &dummy::Vdaf::new(2),
        task.id(),
        task.vdaf_verify_key().unwrap().as_bytes(),
        &aggregation_param,
        &report_id_1,
        &13,
    );
    let report_metadata_1 = ReportMetadata::new(
        report_id_1,
        Time::from_seconds_since_epoch(54320, &TimePrecision::from_seconds(1)),
        Vec::new(),
    );
    let helper_aggregation_job_id = random();

    // Setup datastore.
    datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_metadata_0 = report_metadata_0.clone();
            let report_metadata_1 = report_metadata_1.clone();
            let transcript_0 = transcript_0.clone();
            let transcript_1 = transcript_1.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();

                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_metadata_0.id(),
                    report_metadata_0.time(),
                )
                .await
                .unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_metadata_1.id(),
                    report_metadata_1.time(),
                )
                .await
                .unwrap();

                let job_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            aggregation_param,
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();

                tx.put_report_aggregation(
                    job_id,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_0.id(),
                        *report_metadata_0.time(),
                        0,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: *transcript_0.helper_verify_transitions[0].verify_state(),
                        },
                    ),
                )
                .await
                .unwrap();
                tx.put_report_aggregation(
                    job_id,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata_1.id(),
                        *report_metadata_1.time(),
                        1,
                        None,
                        ReportAggregationState::HelperContinue {
                            verify_state: *transcript_1.helper_verify_transitions[0].verify_state(),
                        },
                    ),
                )
                .await
            })
        })
        .await
        .unwrap();

    // Make request.
    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([
            // Report IDs are in opposite order to what was stored in the datastore.
            VerifyContinue::new(
                *report_metadata_1.id(),
                PingPongMessage::Continue {
                    verifier_message: Vec::new(),
                    verifier_share: Vec::new(),
                },
            ),
            VerifyContinue::new(
                *report_metadata_0.id(),
                PingPongMessage::Continue {
                    verifier_message: Vec::new(),
                    verifier_share: Vec::new(),
                },
            ),
        ]),
    );
    post_aggregation_job_continue_expecting_error(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
        StatusCode::BAD_REQUEST,
        "urn:ietf:params:ppm:dap:error:invalidMessage",
        "The message type for a response was incorrect or the payload was malformed.",
        Some("leader sent unexpected, duplicate, or out-of-order verify steps"),
        None,
    )
    .await;

    assert_task_aggregation_counter(&datastore, *task.id(), TaskAggregationCounter::default())
        .await;
}

#[tokio::test]
async fn aggregate_continue_for_non_waiting_aggregation() {
    let HttpHandlerTest {
        ephemeral_datastore: _ephemeral_datastore,
        datastore,
        router,
        ..
    } = HttpHandlerTest::new().await;

    // Set up parameters.
    let time_precision = TimePrecision::from_seconds(10);
    let task = TaskBuilder::new(
        BatchMode::TimeInterval,
        AggregationMode::Synchronous,
        VdafInstance::Fake { rounds: 1 },
    )
    .with_time_precision(time_precision)
    .build();
    let helper_task = task.helper_view().unwrap();
    let helper_aggregation_job_id = random();
    let report_metadata = ReportMetadata::new(
        ReportId::from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
        Time::from_seconds_since_epoch(54320, &TimePrecision::from_seconds(1)),
        Vec::new(),
    );

    // Setup datastore.
    datastore
        .run_unnamed_tx(|tx| {
            let helper_task = helper_task.clone();
            let report_metadata = report_metadata.clone();

            Box::pin(async move {
                tx.put_aggregator_task(&helper_task).await.unwrap();
                tx.put_scrubbed_report(
                    helper_task.id(),
                    report_metadata.id(),
                    report_metadata.time(),
                )
                .await
                .unwrap();
                let job_id = tx
                    .put_aggregation_job(
                        &UnwrittenAggregationJob::<0, TimeInterval, dummy::Vdaf>::new(
                            *helper_task.id(),
                            dummy::AggregationParam(0),
                            (),
                            Interval::minimal(Time::from_time_precision_units(0)).unwrap(),
                            AggregationJobState::Active {
                                helper_aggregation_job_id,
                            },
                            AggregationJobStep::from(0),
                        ),
                    )
                    .await
                    .unwrap();
                tx.put_report_aggregation(
                    job_id,
                    &UnwrittenReportAggregation::<0, dummy::Vdaf>::new(
                        *helper_task.id(),
                        *report_metadata.id(),
                        *report_metadata.time(),
                        0,
                        None,
                        ReportAggregationState::Failed {
                            report_error: ReportError::VdafVerifyError,
                        },
                    ),
                )
                .await
            })
        })
        .await
        .unwrap();

    // Make request.
    let request = AggregationJobContinueReq::new(
        AggregationJobStep::from(1),
        Vec::from([VerifyContinue::new(
            ReportId::from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            PingPongMessage::Continue {
                verifier_message: Vec::new(),
                verifier_share: Vec::new(),
            },
        )]),
    );
    post_aggregation_job_continue_expecting_error(
        &task,
        helper_aggregation_job_id,
        &request,
        &router,
        StatusCode::BAD_REQUEST,
        "urn:ietf:params:ppm:dap:error:invalidMessage",
        "The message type for a response was incorrect or the payload was malformed.",
        Some("leader sent verify step for non-CONTINUE report aggregation"),
        None,
    )
    .await;

    assert_task_aggregation_counter(&datastore, *task.id(), TaskAggregationCounter::default())
        .await;
}
