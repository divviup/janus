//! In-memory accumulation of aggregation job (& report aggregation) writes, along with related
//! batch aggregation writes.

use std::{borrow::Cow, collections::HashMap, fmt::Debug};

use async_trait::async_trait;
use futures::future::try_join_all;
use janus_aggregator_core::{
    AsyncAggregator,
    batch_mode::AccumulableBatchMode,
    datastore::{
        Error, Transaction,
        models::{
            AggregationJob, AggregationJobBase, AggregationJobDatastoreId, AggregationJobState,
            BatchAggregation, BatchAggregationState, ReportAggregation, ReportAggregationBase,
            ReportAggregationMetadata, ReportAggregationMetadataState, ReportAggregationState,
            UnwrittenAggregationJob, UnwrittenReportAggregation,
        },
        task_counters::TaskAggregationCounter,
    },
};
use janus_core::{report_id::ReportIdChecksumExt as _, vdaf::VdafInstance};
use janus_messages::{
    AggregationJobId, Interval, ReportError, ReportId, ReportIdChecksum, TaskId, Time, VerifyResp,
    VerifyStepResult,
};
use opentelemetry::{
    KeyValue,
    metrics::{Counter, Histogram},
};
use rand::{RngExt, rng};
use tokio::try_join;
use tracing::{Level, warn};

use crate::{Operation, metrics::aggregate_step_failure_types::ACCUMULATE_FAILURE};

/// Buffers pending writes to aggregation jobs and their report aggregations.
///
/// At write time, the state of aggregation jobs is updated based on the state of the constituent
/// report aggregations, and the relevant batch aggregations are updated as appropriate with output
/// shares from finished report aggregations.
///
/// There are three settings where this is used:
///
/// When the leader is creating aggregation jobs in the aggregation job creator, we are writing new
/// `aggregation_jobs` rows and writing new `report_aggregations` rows corresponding to existing
/// `client_reports` rows, which get scrubbed.
///
/// When the helper is creating an aggregation job while handling an aggregation job initialization
/// request, we are writing a new `aggregation_jobs` row, new `report_aggregations` rows
/// corresponding to the report shares in the request and new `client_reports` rows containing
/// scrubbed reports for those same shares.
///
/// When either aggregator is updating an aggregation job based on the most recent message from its
/// peer, we are updating existing `aggregation_job` and `report_aggregations` rows.
///
/// Each of these cases uses different representations of aggregation jobs and report aggregations.
/// For example, when writing new aggregation jobs, we use [`UnwrittenAggregationJob`], but we use
/// [`AggregationJob`] when updating.
///
/// Not all possible combinations of aggregation job and report aggregation representations are
/// valid, so we use implementations of [`WriteType`] to associate representations with the specific
/// logic to handle writing or updating them.
pub struct AggregationJobWriter<const SEED_SIZE: usize, B, A, WT>
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
    WT: WriteType<SEED_SIZE, B, A>,
{
    task_id: TaskId,
    batch_aggregation_shard_count: u64,
    aggregation_parameter: Option<A::AggregationParam>,
    /// Generator for keys in aggregation job hashmaps.
    ///
    /// Ultimately, an [`AggregationJobDatastoreID`] represents a DB primary key value. But this
    /// structure's job is to buffer writes to the database, meaning that it can't yet know what
    /// `id` will be assigned to some job. But we still need to be able to distinguish aggregation
    /// jobs and map report aggregations to them. So we use synthetic datastore IDs generated from
    /// this counter, which are used purely within this module. When aggregation jobs and report
    /// aggregations are written to storage, the datastore assigns a real datastore ID.
    aggregation_job_datastore_id_counter: AggregationJobDatastoreId,
    #[allow(clippy::type_complexity)]
    aggregation_jobs: HashMap<
        AggregationJobDatastoreId,
        AggregationJobInfo<A::OutputShare, WT::AggregationJob, WT::ReportAggregation>,
    >,
    by_batch_identifier_index:
        HashMap<B::BatchIdentifier, HashMap<AggregationJobDatastoreId, Vec<usize>>>,
    metrics: Option<AggregationJobWriterMetrics>,
    task_aggregation_counters: TaskAggregationCounter,
}

impl<const SEED_SIZE: usize, A, B, WT> AggregationJobWriter<SEED_SIZE, B, A, WT>
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
    WT: WriteType<SEED_SIZE, B, A>,
{
    /// Create a new, empty aggregation job writer.
    pub fn new(
        task_id: TaskId,
        batch_aggregation_shard_count: u64,
        metrics: Option<AggregationJobWriterMetrics>,
        task_aggregation_counters: TaskAggregationCounter,
    ) -> Self {
        Self {
            task_id,
            batch_aggregation_shard_count,
            aggregation_parameter: None,
            aggregation_job_datastore_id_counter: AggregationJobDatastoreId::from(0),
            aggregation_jobs: HashMap::new(),
            by_batch_identifier_index: HashMap::new(),
            metrics,
            task_aggregation_counters,
        }
    }

    /// Returns the aggregation parameter of the aggregation jobs, if known.
    ///
    /// All aggregation jobs written at once must have the same aggregation parameter. If at least
    /// one aggregation job has been stored, then its aggregation parameter will be returned.
    /// Otherwise, this writer is empty, and `None` will be returned.
    fn aggregation_parameter(&self) -> &Option<A::AggregationParam> {
        &self.aggregation_parameter
    }

    /// Internal helper to optionally update the aggregation parameter.
    ///
    /// # Panics
    ///
    /// Panics if a different aggregation parameter is provided than what was previously stored.
    fn update_aggregation_parameter(&mut self, aggregation_parameter: &A::AggregationParam) {
        // We don't currently have (or need, at time of writing) logic to allow writing aggregation
        // jobs across different aggregation parameters. Verify that our caller is not trying to do
        // so.
        if let Some(existing_aggregation_parameter) = self.aggregation_parameter.as_ref() {
            assert_eq!(aggregation_parameter, existing_aggregation_parameter);
        } else {
            self.aggregation_parameter = Some(aggregation_parameter.clone());
        }
    }

    /// Add an aggregation job to be written.
    ///
    /// # Panics
    ///
    /// Panics if the aggregation parameter of the aggregation job does not match that of previous
    /// aggregation jobs.
    pub fn put(
        &mut self,
        aggregation_job: WT::AggregationJob,
        mut report_aggregations: Vec<
            WritableReportAggregation<A::OutputShare, WT::ReportAggregation>,
        >,
    ) -> Result<(), Error> {
        self.update_aggregation_parameter(aggregation_job.aggregation_parameter());

        report_aggregations.sort_unstable_by_key(|ra| ra.report_aggregation().ord());

        // Compute batch identifiers first, since computing the batch identifier is fallible and
        // it's nicer to not have to unwind state modifications if we encounter an error.
        let batch_identifiers = report_aggregations
            .iter()
            .map(|ra| {
                B::to_batch_identifier(
                    aggregation_job.partial_batch_identifier(),
                    ra.report_aggregation.time(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(batch_identifiers.len(), report_aggregations.len());

        // Modify our state to record this aggregation job. (starting here, failure is not allowed)
        let datastore_id = self.aggregation_job_datastore_id_counter.increment();

        for (idx, batch_identifier) in batch_identifiers.into_iter().enumerate() {
            self.by_batch_identifier_index
                .entry(batch_identifier)
                .or_default()
                .entry(datastore_id)
                .or_default()
                .push(idx);
        }

        self.aggregation_jobs.insert(
            datastore_id,
            AggregationJobInfo {
                aggregation_job,
                report_aggregations,
            },
        );
        Ok(())
    }

    /// Writes all queued aggregation jobs to the datastore.
    ///
    /// Some report aggregations may turn out to be unaggregatable due to a concurrent collection
    /// operation (aggregation into a collected batch is not allowed). These report aggregations
    /// will be written with a `Failed(BatchCollected)` state.
    ///
    /// A map from aggregation job ID to the associated verification responses (if any) will be
    /// returned, along with aggregation counters indicating occurrences of aggregation-related
    /// events. In the case that a report aggregation was unaggregatable, these verification
    /// responses will be updated from the verification responses originally included in the given
    /// report aggregations.
    #[tracing::instrument(
        name = "AggregationJobWriter::write",
        skip(self, tx),
        err(level = Level::DEBUG),
    )]
    pub async fn write(
        &self,
        vdaf: &A,
        tx: &Transaction<'_>,
    ) -> Result<HashMap<AggregationJobDatastoreId, Vec<VerifyResp>>, Error> {
        // Read & update state based on the aggregation jobs to be written. We will read batch
        // aggregations, then update aggregation jobs/report aggregations/batch aggregations based
        // on the state we read.
        let mut state = WriteState::new(tx, vdaf, self).await?;
        state.fail_report_aggregations_for_collected_batches();
        state.update_batch_aggregations_from_report_aggregations()?;
        state.update_aggregation_job_state_from_report_aggregations();
        state.update_batch_aggregations_from_aggregation_jobs()?;

        // Write aggregation jobs, report aggregations, and batch aggregations back to the
        // datastore.
        let write_agg_jobs_future = try_join_all(state.by_aggregation_job.values().map(
            |aggregation_job_info| async move {
                WT::write_aggregation_job(tx, aggregation_job_info).await
            },
        ));

        // Prevent deadlocks when inserting into shards by providing a deterministic order to shard
        // updates. Suppose two concurrent processes are attempting to update a batch aggregation.
        // We want to avoid this situation:
        //
        // A> BEGIN;
        // A> UPDATE batch_aggregations WHERE ord = 1 ... -- Row with ord 1 is locked for update.
        // B> BEGIN;
        // B> UPDATE batch_aggregations WHERE ord = 2 ... -- Row with ord 2 is locked for update.
        // A> UPDATE batch_aggregations WHERE ord = 2 ... -- A is now blocked waiting for B
        // to finish.
        // B> UPDATE batch_aggregations WHERE ord = 1 ... -- Kaboom!
        //
        // To avoid this, we sort by `batch_identifier` and `ord`.
        //
        // However, `try_join_all` executes futures concurrently thus there's no guarantee that the
        // order will be respected, so there remains the possibility of deadlock. This is rare--in
        // testing we have noticed that the probability of deadlock is drastically lower with a
        // sorted list than with an unsorted list.
        //
        // There could be changes in the `AggregationJobWriter`'s usage patterns or changes in the
        // tokio scheduler that cause this to regress, in which case the next possible solution is
        // to execute batch aggregation updates serially.
        let mut batch_aggregations: Vec<_> = state.batch_aggregations.values().collect();
        batch_aggregations.sort_unstable_by_key(|(_, ba)| (ba.batch_identifier(), ba.ord()));
        let write_batch_aggs_future =
            try_join_all(batch_aggregations.iter().map(|(op, ba)| async move {
                match op {
                    Operation::Put => tx.put_batch_aggregation(ba).await,
                    Operation::Update => tx.update_batch_aggregation(ba).await,
                }
            }));
        try_join!(write_agg_jobs_future, write_batch_aggs_future)?;

        Ok(state
            .by_aggregation_job
            .into_iter()
            .map(|(agg_job_id, agg_job_info)| {
                (
                    agg_job_id,
                    agg_job_info
                        .report_aggregations
                        .iter()
                        .filter_map(|v| v.report_aggregation.last_verify_resp())
                        .cloned()
                        .collect(),
                )
            })
            .collect())
    }
}

/// Generic callback used in the internals of [`AggregationJobWriter`].
///
/// Different implementations and different representations of aggregation jobs and report
/// aggregations are used in different scenarios.
///
/// For example, if we are creating a new row in the `aggregation_jobs` table, then we can't yet
/// know what [`AggregationJobDatastoreId`] will be assigned, so we would use
/// [`UnwrittenAggregationJob`]. But if we're updating a row that already exists, then we use an
/// [`AggregationJob`] value.
#[async_trait]
pub trait WriteType<const SEED_SIZE: usize, B: AccumulableBatchMode, A: AsyncAggregator<SEED_SIZE>>
{
    /// The representation of an aggregation job.
    type AggregationJob: AggregationJobWrite<A::AggregationParam, B::PartialBatchIdentifier>;

    /// The representation of a report aggregation.
    type ReportAggregation: ReportAggregationWrite;

    /// Writes an aggregation job back to the datastore.
    #[allow(private_interfaces)]
    async fn write_aggregation_job<'a>(
        tx: &Transaction<'_>,
        aggregation_job_info: &CowAggregationJobInfo<
            'a,
            A::OutputShare,
            Self::AggregationJob,
            Self::ReportAggregation,
        >,
    ) -> Result<(), Error>;

    fn update_batch_aggregation_for_agg_job(
        batch_aggregation: &mut BatchAggregation<SEED_SIZE, B, A>,
        aggregation_job: &Self::AggregationJob,
    ) -> Result<(), Error>;
}

/// The leader writing a new aggregation job.
///
/// New `report_aggregations` rows are constructed from existing `client_reports` rows, which are
/// then scrubbed.
pub struct LeaderInitialWrite;

#[async_trait]
impl<const SEED_SIZE: usize, B, A> WriteType<SEED_SIZE, B, A> for LeaderInitialWrite
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
{
    type AggregationJob = UnwrittenAggregationJob<SEED_SIZE, B, A>;
    type ReportAggregation = ReportAggregationMetadata;

    #[allow(private_interfaces)]
    async fn write_aggregation_job<'a>(
        tx: &Transaction<'_>,
        aggregation_job_info: &CowAggregationJobInfo<
            'a,
            A::OutputShare,
            UnwrittenAggregationJob<SEED_SIZE, B, A>,
            ReportAggregationMetadata,
        >,
    ) -> Result<(), Error> {
        let job_id = tx
            .put_aggregation_job(&aggregation_job_info.aggregation_job)
            .await?;

        // We must write the aggregation job first since report aggregation rows have a
        // foreign-key constraint on the related aggregation job existing. We could speed
        // things up for initial writes by switching to DEFERRED constraints:
        // https://www.postgresql.org/docs/current/sql-set-constraints.html
        try_join_all(
            aggregation_job_info
                .report_aggregations
                .iter()
                .map(|ra| tx.put_leader_report_aggregation(job_id, ra.report_aggregation())),
        )
        .await?;

        // Scrub the reports we just created report aggregations for.
        // Report scrubbing must wait until after report aggregations have been created,
        // because they have a write-after-read antidependency on the report shares.
        try_join_all(aggregation_job_info.report_aggregations.iter().map(|ra| {
            tx.scrub_client_report(
                aggregation_job_info.aggregation_job.task_id(),
                ra.report_aggregation().report_id(),
            )
        }))
        .await?;
        Ok(())
    }

    fn update_batch_aggregation_for_agg_job(
        batch_aggregation: &mut BatchAggregation<SEED_SIZE, B, A>,
        aggregation_job: &UnwrittenAggregationJob<SEED_SIZE, B, A>,
    ) -> Result<(), Error> {
        // For new writes (inserts) of aggregation jobs in a non-terminal state, increment
        // aggregation_jobs_created.
        if !aggregation_job.state().terminal() {
            *batch_aggregation = BatchAggregation::new(
                *batch_aggregation.task_id(),
                batch_aggregation.batch_identifier().clone(),
                batch_aggregation.aggregation_parameter().clone(),
                batch_aggregation.ord(),
                Interval::EMPTY,
                BatchAggregationState::Aggregating {
                    aggregate_share: None,
                    report_count: 0,
                    checksum: ReportIdChecksum::default(),
                    aggregation_jobs_created: 1,
                    aggregation_jobs_terminated: 0,
                },
            )
            .merged_with(batch_aggregation)?;
        }
        Ok(())
    }
}

/// The helper writing a new aggregation job.
///
/// New `report_aggregations` rows are constructed from an incoming `AggregationJobInitializeReq`
/// and new `client_reports` rows are created in a scrubbed state.
pub struct HelperInitialWrite;

#[async_trait]
impl<const SEED_SIZE: usize, B, A> WriteType<SEED_SIZE, B, A> for HelperInitialWrite
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
{
    type AggregationJob = UnwrittenAggregationJob<SEED_SIZE, B, A>;
    type ReportAggregation = UnwrittenReportAggregation<SEED_SIZE, A>;

    #[allow(private_interfaces)]
    async fn write_aggregation_job<'a>(
        tx: &Transaction<'_>,
        aggregation_job_info: &CowAggregationJobInfo<
            'a,
            A::OutputShare,
            UnwrittenAggregationJob<SEED_SIZE, B, A>,
            UnwrittenReportAggregation<SEED_SIZE, A>,
        >,
    ) -> Result<(), Error> {
        let job_id = tx
            .put_aggregation_job(&aggregation_job_info.aggregation_job)
            .await?;

        try_join_all(
            aggregation_job_info
                .report_aggregations
                .iter()
                .map(|ra| async {
                    let ra = ra
                        .report_aggregation
                        .clone()
                        .into_report_aggregation(job_id);
                    tx.put_report_aggregation(&ra).await
                }),
        )
        .await?;

        Ok(())
    }

    fn update_batch_aggregation_for_agg_job(
        batch_aggregation: &mut BatchAggregation<SEED_SIZE, B, A>,
        aggregation_job: &UnwrittenAggregationJob<SEED_SIZE, B, A>,
    ) -> Result<(), Error> {
        // For new writes (inserts) of aggregation jobs in a non-terminal state, increment
        // aggregation_jobs_created.
        if !aggregation_job.state().terminal() {
            *batch_aggregation = BatchAggregation::new(
                *batch_aggregation.task_id(),
                batch_aggregation.batch_identifier().clone(),
                batch_aggregation.aggregation_parameter().clone(),
                batch_aggregation.ord(),
                Interval::EMPTY,
                BatchAggregationState::Aggregating {
                    aggregate_share: None,
                    report_count: 0,
                    checksum: ReportIdChecksum::default(),
                    aggregation_jobs_created: 1,
                    aggregation_jobs_terminated: 0,
                },
            )
            .merged_with(batch_aggregation)?;
        }
        Ok(())
    }
}

/// Represents a update write of a set of aggregation jobs.
pub struct UpdateWrite;

#[async_trait]
impl<const SEED_SIZE: usize, B, A> WriteType<SEED_SIZE, B, A> for UpdateWrite
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
{
    type AggregationJob = AggregationJob<SEED_SIZE, B, A>;
    type ReportAggregation = ReportAggregation<SEED_SIZE, A>;

    #[allow(private_interfaces)]
    async fn write_aggregation_job<'a>(
        tx: &Transaction<'_>,
        aggregation_job_info: &CowAggregationJobInfo<
            'a,
            A::OutputShare,
            AggregationJob<SEED_SIZE, B, A>,
            ReportAggregation<SEED_SIZE, A>,
        >,
    ) -> Result<(), Error> {
        try_join!(
            tx.update_aggregation_job(&aggregation_job_info.aggregation_job),
            try_join_all(
                aggregation_job_info
                    .report_aggregations
                    .iter()
                    .map(|ra| tx.update_report_aggregation(&ra.report_aggregation)),
            )
        )?;
        Ok(())
    }

    fn update_batch_aggregation_for_agg_job(
        batch_aggregation: &mut BatchAggregation<SEED_SIZE, B, A>,
        aggregation_job: &AggregationJob<SEED_SIZE, B, A>,
    ) -> Result<(), Error> {
        // For updates of aggregation jobs into a terminal state, increment
        // aggregation_jobs_terminated. (This is safe to do since we will not process a terminal
        // aggregation job again.)
        if aggregation_job.state().terminal() {
            *batch_aggregation = BatchAggregation::new(
                *batch_aggregation.task_id(),
                batch_aggregation.batch_identifier().clone(),
                batch_aggregation.aggregation_parameter().clone(),
                batch_aggregation.ord(),
                Interval::EMPTY,
                BatchAggregationState::Aggregating {
                    aggregate_share: None,
                    report_count: 0,
                    checksum: ReportIdChecksum::default(),
                    aggregation_jobs_created: 0,
                    aggregation_jobs_terminated: 1,
                },
            )
            .merged_with(batch_aggregation)?;
        }
        Ok(())
    }
}

/// Contains internal state & implementation details of [`AggregationJobWriter::write`].
///
/// This tracks in-memory adjustments to aggregation jobs and report aggregations behind
/// copy-on-write smart pointers, and maintains indices to efficiently look up aggregation jobs,
/// report aggregations, and batch aggregations.
struct WriteState<'a, const SEED_SIZE: usize, B, A, WT>
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
    WT: WriteType<SEED_SIZE, B, A>,
{
    writer: &'a AggregationJobWriter<SEED_SIZE, B, A, WT>,
    batch_aggregation_ord: u64,
    #[allow(clippy::type_complexity)]
    by_aggregation_job: HashMap<
        AggregationJobDatastoreId,
        CowAggregationJobInfo<'a, A::OutputShare, WT::AggregationJob, WT::ReportAggregation>,
    >,
    batch_aggregations: HashMap<B::BatchIdentifier, (Operation, BatchAggregation<SEED_SIZE, B, A>)>,
}

/// An aggregation job and its accompanying report aggregations.
struct AggregationJobInfo<OS: Clone, AJ: Clone, RA: Clone> {
    aggregation_job: AJ,
    report_aggregations: Vec<WritableReportAggregation<OS, RA>>,
}

/// Copy-on-write version of [`AggregationJobInfo`].
struct CowAggregationJobInfo<'a, OS: Clone, AJ: Clone, RA: Clone> {
    aggregation_job: Cow<'a, AJ>,
    report_aggregations: Vec<Cow<'a, WritableReportAggregation<OS, RA>>>,
}

impl<'a, const SEED_SIZE: usize, B, A, WT> WriteState<'a, SEED_SIZE, B, A, WT>
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
    WT: WriteType<SEED_SIZE, B, A>,
{
    /// Construct a new set of lookup maps and copy-on-write data structures, from a provided set of
    /// aggregation jobs and the current state of the datastore.
    pub async fn new(
        tx: &Transaction<'_>,
        vdaf: &A,
        writer: &'a AggregationJobWriter<SEED_SIZE, B, A, WT>,
    ) -> Result<Self, Error> {
        let aggregation_parameter = if let Some(ap) = writer.aggregation_parameter() {
            ap
        } else {
            return Ok(Self {
                writer,
                batch_aggregation_ord: 0,
                by_aggregation_job: HashMap::default(),
                batch_aggregations: HashMap::default(),
            });
        };

        // Create a copy-on-write instance of our state to allow efficient imperative updates with
        // the possibility of needing to retry the entire write. (Copy-on-write is used here as
        // modifying state requires cloning it to permit retry; but the common case is that most
        // pieces of state will not be modified, so using CoW avoids the cost of cloning.)
        let by_aggregation_job = writer
            .aggregation_jobs
            .iter()
            .map(
                |(
                    aggregation_job_datastore_id,
                    AggregationJobInfo {
                        aggregation_job,
                        report_aggregations,
                    },
                )| {
                    (
                        *aggregation_job_datastore_id,
                        CowAggregationJobInfo {
                            aggregation_job: Cow::Borrowed(aggregation_job),
                            report_aggregations: report_aggregations
                                .iter()
                                .map(Cow::Borrowed)
                                .collect(),
                        },
                    )
                },
            )
            .collect();

        // Read all relevant batch aggregations from the datastore.
        let batch_aggregation_ord = rng().random_range(0..writer.batch_aggregation_shard_count);
        let batch_aggregations = try_join_all(writer.by_batch_identifier_index.keys().map(
            |batch_identifier| {
                tx.get_batch_aggregation::<SEED_SIZE, B, A>(
                    vdaf,
                    &writer.task_id,
                    batch_identifier,
                    aggregation_parameter,
                    batch_aggregation_ord,
                )
            },
        ))
        .await?;

        let batch_aggregations: HashMap<_, _> = batch_aggregations
            .into_iter()
            .flatten()
            .map(|ba| (ba.batch_identifier().clone(), (Operation::Update, ba)))
            .collect();

        Ok(Self {
            writer,
            batch_aggregation_ord,
            by_aggregation_job,
            batch_aggregations,
        })
    }

    /// Update report aggregations with failure states if they land in already-collected batches.
    /// Returns the set of report IDs which were found to be unwritable.
    fn fail_report_aggregations_for_collected_batches(&mut self) {
        // Update in-memory state of report aggregations: any report aggregations applying to a
        // batch which is not still accepting aggregations (i.e. not in the Aggregating state)
        // instead fail with a BatchCollected error (unless they were already in an failed state).
        for (batch_identifier, by_aggregation_job_index) in &self.writer.by_batch_identifier_index {
            if self
                .batch_aggregations
                .get(batch_identifier)
                .map(|(_, b)| b.state().is_accepting_aggregations())
                .unwrap_or(true)
            {
                continue;
            }

            for (aggregation_job_id, report_aggregation_idxs) in by_aggregation_job_index {
                // If we are abandoning this aggregation job, don't modify any of the report
                // aggregations.
                //
                // Unwrap safety: index lookup.
                let aggregation_job = &self
                    .by_aggregation_job
                    .get(aggregation_job_id)
                    .unwrap()
                    .aggregation_job;
                if aggregation_job.state().abandoned() {
                    continue;
                }

                for idx in report_aggregation_idxs {
                    // unwrap safety: index lookup
                    let report_aggregation = self
                        .by_aggregation_job
                        .get_mut(aggregation_job_id)
                        .unwrap()
                        .report_aggregations
                        .get_mut(*idx)
                        .unwrap();
                    if report_aggregation.report_aggregation.is_failed() {
                        continue;
                    }

                    report_aggregation
                        .to_mut()
                        .set_failure(ReportError::BatchCollected);
                }
            }
        }
    }

    /// Update batch aggregations to reflect the report aggregations that will be written.
    fn update_batch_aggregations_from_report_aggregations(&mut self) -> Result<(), Error> {
        let aggregation_parameter = if let Some(ap) = self.writer.aggregation_parameter() {
            ap
        } else {
            // None means there are no aggregation jobs to write, so we can safely short-circuit.
            return Ok(());
        };

        for (batch_identifier, by_aggregation_job_index) in &self.writer.by_batch_identifier_index {
            // Grab the batch aggregation we read for this batch identifier, or create a new empty
            // one to aggregate into.
            let (_, batch_aggregation) = self
                .batch_aggregations
                .entry(batch_identifier.clone())
                .or_insert_with(|| {
                    (
                        Operation::Put,
                        BatchAggregation::new(
                            self.writer.task_id,
                            batch_identifier.clone(),
                            aggregation_parameter.clone(),
                            self.batch_aggregation_ord,
                            Interval::EMPTY,
                            BatchAggregationState::Aggregating {
                                aggregate_share: None,
                                report_count: 0,
                                checksum: ReportIdChecksum::default(),
                                aggregation_jobs_created: 0,
                                aggregation_jobs_terminated: 0,
                            },
                        ),
                    )
                });

            // Never update a batch aggregation which is no longer aggregating (because it has been
            // collected or scrubbed).
            if !batch_aggregation.state().is_accepting_aggregations() {
                continue;
            }

            for (aggregation_job_id, report_aggregation_idxs) in by_aggregation_job_index {
                // unwrap safety: index lookup
                let aggregation_job_info =
                    self.by_aggregation_job.get_mut(aggregation_job_id).unwrap();

                // Update the batch aggregation based on the state of each finished report
                // aggregation.
                for ra_idx in report_aggregation_idxs {
                    // unwrap safety: index lookup
                    let report_aggregation = aggregation_job_info
                        .report_aggregations
                        .get_mut(*ra_idx)
                        .unwrap();

                    let mut is_finished = false;
                    let ra_batch_aggregation = BatchAggregation::new(
                        self.writer.task_id,
                        batch_identifier.clone(),
                        aggregation_parameter.clone(),
                        self.batch_aggregation_ord,
                        Interval::minimal(*report_aggregation.report_aggregation.time())?,
                        if let Some(output_share) = report_aggregation.is_finished() {
                            is_finished = true;
                            BatchAggregationState::Aggregating {
                                aggregate_share: Some(output_share.clone().into()),
                                report_count: 1,
                                checksum: ReportIdChecksum::for_report_id(
                                    report_aggregation.report_aggregation.report_id(),
                                ),
                                aggregation_jobs_created: 0,
                                aggregation_jobs_terminated: 0,
                            }
                        } else {
                            BatchAggregationState::Aggregating {
                                aggregate_share: None,
                                report_count: 0,
                                checksum: ReportIdChecksum::default(),
                                aggregation_jobs_created: 0,
                                aggregation_jobs_terminated: 0,
                            }
                        },
                    );

                    match ra_batch_aggregation.merged_with(batch_aggregation) {
                        Ok(merged_batch_aggregation) => {
                            if is_finished {
                                self.writer.task_aggregation_counters.increment_success();
                                if let Some(metrics) = &self.writer.metrics {
                                    metrics.record();
                                }
                            }
                            *batch_aggregation = merged_batch_aggregation
                        }
                        Err(err) => {
                            warn!(
                                report_id = %report_aggregation.report_aggregation.report_id(),
                                ?err,
                                "Couldn't update batch aggregation",
                            );
                            if let Some(metrics) = &self.writer.metrics {
                                metrics
                                    .aggregate_step_failure_counter
                                    .add(1, &[KeyValue::new("type", ACCUMULATE_FAILURE)])
                            }
                            self.writer
                                .task_aggregation_counters
                                .increment_with_report_error(ReportError::VdafVerifyError);
                            report_aggregation
                                .to_mut()
                                .set_failure(ReportError::VdafVerifyError);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Update aggregation job states if all their report aggregations have reached a terminal
    /// state.
    fn update_aggregation_job_state_from_report_aggregations(&mut self) {
        // Update in-memory state of aggregation jobs: any aggregation jobs whose report
        // aggregations are all in a terminal state should be considered Finished (unless the
        // aggregation job was already in a terminal state).
        for CowAggregationJobInfo {
            aggregation_job,
            report_aggregations,
        } in self.by_aggregation_job.values_mut()
        {
            if aggregation_job.state().terminal() {
                continue;
            }

            if report_aggregations
                .iter()
                .all(|ra| ra.report_aggregation.is_terminal())
            {
                *aggregation_job.to_mut() =
                    aggregation_job.with_state(AggregationJobState::Finished {
                        helper_aggregation_job_id: aggregation_job.dap_id().copied(),
                    });
            }
        }
    }

    /// Update batch aggregation state based on aggregation job state.
    fn update_batch_aggregations_from_aggregation_jobs(&mut self) -> Result<(), Error> {
        let aggregation_parameter = if let Some(ap) = self.writer.aggregation_parameter() {
            ap
        } else {
            // None means there are no aggregation jobs to write, so we can safely short-circuit.
            return Ok(());
        };

        for (batch_identifier, by_aggregation_job_index) in &self.writer.by_batch_identifier_index {
            // Grab the batch aggregation we read for this batch identifier, or create a new empty
            // one to aggregate into.
            let (_, batch_aggregation) = self
                .batch_aggregations
                .entry(batch_identifier.clone())
                .or_insert_with(|| {
                    (
                        Operation::Put,
                        BatchAggregation::new(
                            self.writer.task_id,
                            batch_identifier.clone(),
                            aggregation_parameter.clone(),
                            self.batch_aggregation_ord,
                            Interval::EMPTY,
                            BatchAggregationState::Aggregating {
                                aggregate_share: None,
                                report_count: 0,
                                checksum: ReportIdChecksum::default(),
                                aggregation_jobs_created: 0,
                                aggregation_jobs_terminated: 0,
                            },
                        ),
                    )
                });

            // Never update a batch aggregation which is no longer aggregating (because it has been
            // collected or scrubbed).
            if !batch_aggregation.state().is_accepting_aggregations() {
                continue;
            }

            for aggregation_job_id in by_aggregation_job_index.keys() {
                // Update the batch aggregation based on the aggregation job & the write type.
                // unwrap safety: index lookup
                let aggregation_job = self
                    .by_aggregation_job
                    .get(aggregation_job_id)
                    .unwrap()
                    .aggregation_job
                    .as_ref();
                WT::update_batch_aggregation_for_agg_job(batch_aggregation, aggregation_job)?;
            }
        }
        Ok(())
    }
}

/// A report aggregation and possibly an output share.
///
/// We do not store individual report output shares in the `report_aggregations` table, preferring
/// instead to immediately accumulate them into a `batch_aggregations` row. For that reason, the
/// various representations of report aggregations do not include an output share, and we instead
/// use this struct to carry those two values around together.
#[derive(Clone, Debug)]
pub struct WritableReportAggregation<OutputShare, ReportAggregation> {
    report_aggregation: ReportAggregation,
    output_share: Option<OutputShare>,
}

impl<OS, RA> WritableReportAggregation<OS, RA>
where
    RA: ReportAggregationWrite,
{
    /// Creates a new WritableReportAggregation.
    ///
    /// # Panics
    ///
    /// Panics if the report aggregation is Finished but no output share is provided, or if the
    /// report aggregation is not Finished but an output share is provided.
    pub fn new<const SEED_SIZE: usize, A>(
        report_aggregation: RA,
        output_share: Option<A::OutputShare>,
    ) -> Self
    where
        A: AsyncAggregator<SEED_SIZE, OutputShare = OS>,
    {
        assert!(output_share.is_some() == report_aggregation.is_finished());
        Self {
            report_aggregation,
            output_share,
        }
    }

    /// Retrieves the report aggregation to be written.
    pub fn report_aggregation(&self) -> &RA {
        &self.report_aggregation
    }

    /// Sets the wrapped `ReportAggregation` to a failure with the provided error.
    pub fn set_failure(&mut self, report_error: ReportError) {
        self.report_aggregation = self.report_aggregation.with_failure(report_error)
    }

    pub fn is_finished(&self) -> Option<&OS> {
        if self.report_aggregation.is_finished() {
            self.output_share.as_ref()
        } else {
            None
        }
    }
}

/// Abstracts over representations of an aggregation job.
///
/// Implemented by [`AggregationJob`] (for updating existing jobs) and [`UnwrittenAggregationJob`]
/// (for inserting new jobs).
#[async_trait]
pub trait AggregationJobWrite<AggregationParam, PartialBatchIdentifier>: Clone + Debug {
    /// The [`AggregationJobId`] of this job, if one has been assigned.
    fn dap_id(&self) -> Option<&AggregationJobId>;

    fn aggregation_parameter(&self) -> &AggregationParam;

    fn partial_batch_identifier(&self) -> &PartialBatchIdentifier;

    fn state(&self) -> &AggregationJobState;

    /// Construct a new value identical to this one but with the provided state.
    fn with_state(&self, state: AggregationJobState) -> Self;
}

/// [`AggregationJob`] and [`UnwrittenAggregationJob`] are type aliases of [`AggregationJobBase`] so
/// this impl covers both types.
#[async_trait]
impl<const SEED_SIZE: usize, B, A, D>
    AggregationJobWrite<A::AggregationParam, B::PartialBatchIdentifier>
    for AggregationJobBase<SEED_SIZE, B, A, D>
where
    B: AccumulableBatchMode,
    A: AsyncAggregator<SEED_SIZE>,
    D: Copy + Debug + Send + Sync,
{
    fn dap_id(&self) -> Option<&AggregationJobId> {
        self.dap_id()
    }

    fn aggregation_parameter(&self) -> &A::AggregationParam {
        self.aggregation_parameter()
    }

    fn partial_batch_identifier(&self) -> &B::PartialBatchIdentifier {
        self.partial_batch_identifier()
    }

    fn state(&self) -> &AggregationJobState {
        self.state()
    }

    fn with_state(&self, state: AggregationJobState) -> Self {
        self.clone().with_state(state)
    }
}

/// Abstracts over multiple representations of a report aggregation.
///
/// Implemented by [`UnwrittenReportAggregation`] (for initial helper writes),
/// [`ReportAggregationMetadata`] (for initial leader writes) and [`ReportAggregation`] (for
/// updating existing report aggregations).
#[async_trait]
pub trait ReportAggregationWrite: Clone + Debug + Send + Sync {
    /// Returns the order of this report aggregation in its aggregation job.
    fn ord(&self) -> u64;

    /// Returns the report ID associated with this report aggregation.
    fn report_id(&self) -> &ReportId;

    /// Returns the client timestamp associated with this report aggregation.
    fn time(&self) -> &Time;

    /// Returns whether this report aggregation is (successfully) finished.
    fn is_finished(&self) -> bool;

    /// Returns whether this report aggregation is failed.
    fn is_failed(&self) -> bool;

    /// Returns a new report aggregation corresponding to this report aggregation updated to have
    /// the "Failed" state, with the given [`ReportError`].
    fn with_failure(&self, report_error: ReportError) -> Self;

    /// Returns the last verification response from this report aggregation, if any.
    fn last_verify_resp(&self) -> Option<&VerifyResp>;

    /// Returns whether this report aggregation is in a terminal state ("Finished" or "Failed").
    fn is_terminal(&self) -> bool {
        self.is_finished() || self.is_failed()
    }
}

/// [`ReportAggregation`] and [`UnwrittenReportAggregation`] are type aliases of
/// [`ReportAggregationBase`] so this impl covers both types.
#[async_trait]
impl<const SEED_SIZE: usize, A: AsyncAggregator<SEED_SIZE>, D: Copy + Debug + Sync + Send>
    ReportAggregationWrite for ReportAggregationBase<SEED_SIZE, A, D>
{
    fn ord(&self) -> u64 {
        self.ord()
    }

    fn report_id(&self) -> &ReportId {
        self.report_id()
    }

    fn time(&self) -> &Time {
        self.time()
    }

    fn is_finished(&self) -> bool {
        matches!(self.state(), ReportAggregationState::Finished)
    }

    fn is_failed(&self) -> bool {
        matches!(self.state(), ReportAggregationState::Failed { .. })
    }

    fn with_failure(&self, report_error: ReportError) -> Self {
        let mut report_aggregation = self
            .clone()
            .with_state(ReportAggregationState::Failed { report_error });

        // This check effectively checks if we are the Helper. (The Helper will always set
        // last_verify_resp for all non-failed report aggregations, and most failed report
        // aggregations [everything but ReportDropped].)
        if report_aggregation.last_verify_resp().is_some() {
            let report_id = *report_aggregation.report_id();
            report_aggregation = report_aggregation.with_last_verify_resp(Some(VerifyResp::new(
                report_id,
                VerifyStepResult::Reject(report_error),
            )));
        }

        report_aggregation
    }

    /// Returns the last verification response from this report aggregation, if any.
    fn last_verify_resp(&self) -> Option<&VerifyResp> {
        self.last_verify_resp()
    }
}

#[async_trait]
impl ReportAggregationWrite for ReportAggregationMetadata {
    fn ord(&self) -> u64 {
        self.ord()
    }

    fn report_id(&self) -> &ReportId {
        self.report_id()
    }

    fn time(&self) -> &Time {
        self.time()
    }

    fn is_finished(&self) -> bool {
        false
    }

    fn is_failed(&self) -> bool {
        matches!(self.state(), ReportAggregationMetadataState::Failed { .. })
    }

    fn with_failure(&self, report_error: ReportError) -> Self {
        self.clone()
            .with_state(ReportAggregationMetadataState::Failed { report_error })
    }

    /// Returns the last verification response from this report aggregation, if any.
    fn last_verify_resp(&self) -> Option<&VerifyResp> {
        None
    }
}

/// Metrics for the aggregation job writer.
#[derive(Clone)]
pub struct AggregationJobWriterMetrics {
    pub vdaf_instance: VdafInstance,
    pub report_aggregation_success_counter: Counter<u64>,
    pub aggregate_step_failure_counter: Counter<u64>,
    pub aggregated_report_share_dimension_histogram: Histogram<u64>,
}

impl AggregationJobWriterMetrics {
    fn record(&self) {
        self.report_aggregation_success_counter.add(1, &[]);
        // Bucket written reports by the size of their encoded
        // measurement in field elements.
        match self.vdaf_instance {
            VdafInstance::Prio3Count => self
                .aggregated_report_share_dimension_histogram
                .record(1, &[KeyValue::new("type", "Prio3Count")]),

            VdafInstance::Prio3Sum { max_measurement } => {
                self.aggregated_report_share_dimension_histogram.record(
                    max_measurement
                        .checked_ilog2()
                        .map(|v| v as u64 + 1)
                        .unwrap_or(0),
                    &[KeyValue::new("type", "Prio3Sum")],
                )
            }

            VdafInstance::Prio3SumVec {
                length,
                max_measurement,
                ..
            } => self.aggregated_report_share_dimension_histogram.record(
                (length
                    * max_measurement
                        .checked_ilog2()
                        .map(|v| v as usize + 1)
                        .unwrap_or(0)) as u64,
                &[KeyValue::new("type", "Prio3SumVec")],
            ),

            VdafInstance::Prio3SumVecField64MultiproofHmacSha256Aes128 {
                length,
                max_measurement,
                ..
            } => self.aggregated_report_share_dimension_histogram.record(
                (length
                    * max_measurement
                        .checked_ilog2()
                        .map(|v| v as usize + 1)
                        .unwrap_or(0)) as u64,
                &[KeyValue::new(
                    "type",
                    "Prio3SumVecField64MultiproofHmacSha256Aes128",
                )],
            ),

            VdafInstance::Prio3Histogram { length, .. } => {
                self.aggregated_report_share_dimension_histogram.record(
                    u64::try_from(length).unwrap_or(u64::MAX),
                    &[KeyValue::new("type", "Prio3Histogram")],
                )
            }

            #[cfg(feature = "test-util")]
            VdafInstance::Fake { rounds: _ }
            | VdafInstance::FakeFailsVerifyInit
            | VdafInstance::FakeFailsVerifyStep => self
                .aggregated_report_share_dimension_histogram
                .record(0, &[KeyValue::new("type", "Fake")]),
            _ => self
                .aggregated_report_share_dimension_histogram
                .record(0, &[KeyValue::new("type", "unknown")]),
        }
    }
}
