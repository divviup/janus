//! Various in-memory caches that can be used by an aggregator.

use std::{
    cmp::Reverse,
    collections::HashMap,
    fmt::Debug,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use educe::Educe;
use janus_aggregator_core::{
    datastore::{
        Datastore,
        models::{HpkeKeyState, HpkeKeypair},
    },
    taskprov::PeerAggregator,
};
use janus_core::hpke::{self, HpkeCiphersuite};
use janus_messages::{HpkeConfig, HpkeConfigId, Role, TaskId};
use moka::{
    Entry,
    future::{Cache, CacheBuilder},
    ops::compute::Op,
};
use opentelemetry::{KeyValue, metrics::Counter};
use tokio::{spawn, task::JoinHandle, time::sleep};
use tracing::{debug, error};
use url::Url;

use crate::aggregator::{Error, TaskAggregator, report_writer::ReportWriteBatcher};

type HpkeConfigs = Arc<Vec<HpkeConfig>>;
type HpkeKeypairs = HashMap<HpkeConfigId, Arc<hpke::HpkeKeypair>>;

#[derive(Educe)]
#[educe(Debug)]
pub struct HpkeKeypairCache {
    // We use a std::sync::Mutex in this cache because we won't hold locks across `.await`
    // boundaries. StdMutex is lighter weight than `tokio::sync::Mutex`.
    /// The cache state: HPKE configs for advertisement, and keypairs for decryption.
    state: Arc<StdMutex<HpkeKeypairCacheState>>,

    /// Handle for task responsible for periodically refreshing the cache.
    refresh_handle: JoinHandle<()>,

    /// Order in which to advertise HPKE configurations with different ciphersuites.
    #[cfg(feature = "test-util")]
    algorithm_priority: Vec<HpkeCiphersuite>,

    #[cfg(feature = "test-util")]
    #[educe(Debug(ignore))]
    keypair_use_counter: Counter<u64>,
}

#[derive(Debug, Default)]
struct HpkeKeypairCacheState {
    /// HPKE configs for advertisement.
    configs: HpkeConfigs,

    /// HPKE keypairs for report decryption.
    keypairs: HpkeKeypairs,
}

impl HpkeKeypairCache {
    pub const DEFAULT_REFRESH_INTERVAL: Duration =
        Duration::from_secs(60 * 30 /* 30 minutes */);

    /// Specifies no preference between different HPKE ciphersuites.
    pub const HPKE_ALGORITHM_PRIORITY_NO_PREFERENCE: Vec<HpkeCiphersuite> = Vec::new();

    const WAIT_RETRY_INTERVAL: Duration = Duration::from_secs(1);
    const WAIT_MAX_RETRIES: u32 = 10;

    pub async fn new(
        datastore: Arc<Datastore>,
        refresh_interval: Duration,
        algorithm_priority: Vec<HpkeCiphersuite>,
        keypair_use_counter: Counter<u64>,
    ) -> Result<Self, Error> {
        let state = Arc::new(Default::default());

        // Initial cache load.
        Self::refresh_inner(
            &datastore,
            &state,
            &algorithm_priority,
            &keypair_use_counter,
        )
        .await?;

        // Start refresh task.
        let refresh_handle = spawn({
            let datastore = Arc::clone(&datastore);
            let state = Arc::clone(&state);
            let algorithm_priority = algorithm_priority.clone();
            let keypair_use_counter = keypair_use_counter.clone();

            async move {
                loop {
                    sleep(refresh_interval).await;

                    let now = Instant::now();
                    let result = Self::refresh_inner(
                        &datastore,
                        &state,
                        &algorithm_priority,
                        &keypair_use_counter,
                    )
                    .await;
                    let elapsed = now.elapsed();

                    match result {
                        Ok(_) => debug!(?elapsed, "successfully refreshed HPKE keypair cache"),
                        Err(err) => error!(?err, ?elapsed, "failed to refresh HPKE keypair cache"),
                    }
                }
            }
        });

        Ok(Self {
            state,
            refresh_handle,
            #[cfg(feature = "test-util")]
            algorithm_priority,
            #[cfg(feature = "test-util")]
            keypair_use_counter,
        })
    }

    async fn get_hpke_keypairs(datastore: &Datastore) -> Result<Vec<HpkeKeypair>, Error> {
        // We need to ensure that there's at least one active or pinned keypair in the database
        // before proceeding.
        for _ in 0..Self::WAIT_MAX_RETRIES {
            let keypairs = datastore
                .run_tx("refresh_hpke_keypairs_cache", |tx| {
                    Box::pin(async move { tx.get_hpke_keypairs().await })
                })
                .await?;

            if keypairs.iter().any(|keypair| {
                matches!(keypair.state(), HpkeKeyState::Active | HpkeKeyState::Pinned)
            }) {
                return Ok(keypairs);
            }

            // We sleep and retry to ensure that a separate concurrently running key rotator has
            // the chance to do its work, before failing the process.
            debug!("no active or pinned HPKE keys present in database, retrying");
            sleep(Self::WAIT_RETRY_INTERVAL).await;
        }
        Err(Error::Internal(
            "no active or pinned HPKE keys present in database".into(),
        ))
    }

    #[tracing::instrument(skip_all, err)]
    async fn refresh_inner(
        datastore: &Datastore,
        state: &StdMutex<HpkeKeypairCacheState>,
        algorithm_priority: &[HpkeCiphersuite],
        keypair_use_counter: &Counter<u64>,
    ) -> Result<(), Error> {
        let mut hpke_keypairs = Self::get_hpke_keypairs(datastore).await?;

        // Sort by algorithm priority order, then by the time when the keypair was made active,
        // newest first. If a ciphersuite is not in the priority list, it goes after those that are.
        hpke_keypairs.sort_by_key(|keypair| {
            (
                algorithm_priority
                    .iter()
                    .position(|ciphersuite| *ciphersuite == keypair.ciphersuite())
                    .unwrap_or(usize::MAX),
                Reverse(keypair.last_state_change_at().naive_utc()),
            )
        });

        // Filter active and pinned keypairs and collect their public parts. This is advertised to
        // clients.
        let configs = Arc::new(
            hpke_keypairs
                .iter()
                .filter(|keypair| {
                    matches!(keypair.state(), HpkeKeyState::Active | HpkeKeyState::Pinned)
                })
                .map(|keypair| keypair.hpke_keypair().config().clone())
                .collect::<Vec<HpkeConfig>>(),
        );

        // Build a mapping of keypairs indexed by HpkeConfigId for use by the aggregator.
        let keypairs = hpke_keypairs
            .iter()
            .map(|keypair| {
                let keypair = keypair.hpke_keypair().clone();
                (*keypair.config().id(), Arc::new(keypair))
            })
            .collect::<HashMap<_, _>>();

        for id in keypairs.keys() {
            keypair_use_counter.add(
                0,
                &[KeyValue::new("hpke_config_id", i64::from(u8::from(*id)))],
            );
        }

        let mut state = state.lock().unwrap();
        *state = HpkeKeypairCacheState { configs, keypairs };
        Ok(())
    }

    #[cfg(feature = "test-util")]
    pub async fn refresh(&self, datastore: &Datastore) -> Result<(), Error> {
        Self::refresh_inner(
            datastore,
            &self.state,
            &self.algorithm_priority,
            &self.keypair_use_counter,
        )
        .await
    }

    /// Retrieve active configs for config advertisement. This only returns configs for keypairs
    /// that are in the `[HpkeKeyState::Active]` state.
    pub fn configs(&self) -> HpkeConfigs {
        let state = self.state.lock().unwrap();
        Arc::clone(&state.configs)
    }

    /// Retrieve a keypair by ID for report decryption. This retrieves keypairs that are in any
    /// state.
    pub fn keypair(&self, id: &HpkeConfigId) -> Option<Arc<hpke::HpkeKeypair>> {
        let state = self.state.lock().unwrap();
        state.keypairs.get(id).cloned()
    }
}

impl Drop for HpkeKeypairCache {
    fn drop(&mut self) {
        self.refresh_handle.abort()
    }
}

/// Caches taskprov [`PeerAggregator`]'s. This cache is never invalidated, so the process needs to
/// be restarted if there are any changes to peer aggregators.
#[derive(Debug)]
pub struct PeerAggregatorCache {
    peers: Vec<PeerAggregator>,
}

impl PeerAggregatorCache {
    pub async fn new(datastore: &Datastore) -> Result<Self, Error> {
        Ok(Self {
            peers: datastore
                .run_tx("refresh_peer_aggregators_cache", |tx| {
                    Box::pin(async move { tx.get_taskprov_peer_aggregators().await })
                })
                .await?
                .into_iter()
                .collect(),
        })
    }

    pub fn get(&self, endpoint: &Url, role: &Role) -> Option<&PeerAggregator> {
        // The peer aggregator table is unlikely to be more than a few entries long (1-2 entries),
        // so a linear search should be fine.
        self.peers
            .iter()
            .find(|peer| peer.endpoint() == endpoint && peer.peer_role() == role)
    }
}

#[derive(Debug)]
pub struct TaskAggregatorCache {
    datastore: Arc<Datastore>,
    report_writer: Arc<ReportWriteBatcher>,
    cache: Cache<TaskId, TaskAggregatorRef>,
    cache_none: bool,
}

/// An Arc reference to a TaskAggregator. None indicates that there is no such task aggregator in
/// the database.
type TaskAggregatorRef = Option<Arc<TaskAggregator>>;

pub const TASK_AGGREGATOR_CACHE_DEFAULT_TTL: Duration = Duration::from_secs(600);
pub const TASK_AGGREGATOR_CACHE_DEFAULT_CAPACITY: u64 = 10_000;

impl TaskAggregatorCache {
    pub fn new(
        datastore: Arc<Datastore>,
        report_writer: ReportWriteBatcher,
        cache_none: bool,
        capacity: u64,
        ttl: Duration,
    ) -> Self {
        Self {
            datastore,
            report_writer: Arc::new(report_writer),
            cache: CacheBuilder::new(capacity).time_to_live(ttl).build(),
            cache_none,
        }
    }

    pub async fn get(&self, task_id: &TaskId) -> Result<TaskAggregatorRef, Error> {
        Ok(self
            .cache
            .entry(*task_id)
            .and_try_compute_with(|entry| async move {
                match entry {
                    Some(_) => Ok::<_, Error>(Op::Nop),
                    None => {
                        let task = self
                            .datastore
                            .run_tx("task_aggregator_get_task", |tx| {
                                let task_id = *task_id;
                                Box::pin(async move { tx.get_aggregator_task(&task_id).await })
                            })
                            .await?
                            .map(|task| TaskAggregator::new(task, Arc::clone(&self.report_writer)))
                            .transpose()?
                            .map(Arc::new);
                        match task {
                            Some(task) => Ok(Op::Put(Some(task))),
                            None => {
                                if self.cache_none {
                                    Ok(Op::Put(None))
                                } else {
                                    Ok(Op::Nop)
                                }
                            }
                        }
                    }
                }
            })
            .await?
            .into_entry()
            .map_or_else(|| None, Entry::into_value))
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use chrono::{DateTime, Utc};
    use janus_aggregator_core::{
        datastore::{models::HpkeKeyState, test_util::ephemeral_datastore},
        task::{AggregationMode, BatchMode, test_util::TaskBuilder},
        test_util::noop_meter,
    };
    use janus_core::{
        hpke::HpkeKeypair,
        test_util::{install_test_trace_subscriber, runtime::TestRuntime},
        time::MockClock,
        vdaf::VdafInstance,
    };
    use janus_messages::{Interval, TimePrecision};
    use tokio::time::sleep;

    use crate::{
        aggregator::report_writer::ReportWriteBatcher,
        cache::{HpkeKeypairCache, TaskAggregatorCache},
        metrics::keypair_use_counter,
    };

    #[tokio::test]
    async fn hpke_keypair_cache() {
        install_test_trace_subscriber();
        let clock = MockClock::default();
        let ephemeral_datastore = ephemeral_datastore().await;
        let datastore = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);

        // On empty DB, this should block waiting for an HPKE keypair to be placed, so spawn it to
        // let it poll in the background.
        let cache = tokio::spawn({
            let datastore = datastore.clone();
            async move {
                HpkeKeypairCache::new(
                    datastore,
                    HpkeKeypairCache::DEFAULT_REFRESH_INTERVAL,
                    HpkeKeypairCache::HPKE_ALGORITHM_PRIORITY_NO_PREFERENCE,
                    keypair_use_counter(&noop_meter()),
                )
                .await
            }
        });

        // Insert a new active key in the foreground, after a short wait.
        sleep(Duration::from_secs(1)).await;
        let keypair = HpkeKeypair::test();
        datastore
            .run_unnamed_tx(|tx| {
                let keypair = keypair.clone();
                Box::pin(async move {
                    tx.put_hpke_keypair(&keypair).await?;
                    tx.set_hpke_keypair_state(keypair.config().id(), &HpkeKeyState::Active)
                        .await
                })
            })
            .await
            .unwrap();

        let cache = cache.await.unwrap().unwrap();
        assert_eq!(
            cache.keypair(keypair.config().id()).unwrap(),
            Arc::new(keypair),
        );
    }

    #[tokio::test]
    async fn task_aggregator_cache() {
        install_test_trace_subscriber();
        let clock = MockClock::default();
        let ephemeral_datastore = ephemeral_datastore().await;
        let datastore = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);

        let ttl = Duration::from_millis(500);
        let task_aggregators = TaskAggregatorCache::new(
            Arc::clone(&datastore),
            ReportWriteBatcher::new(
                Arc::clone(&datastore),
                TestRuntime::default(),
                100,                      // doesn't matter
                100,                      // doesn't matter
                Duration::from_secs(100), // doesn't matter
            ),
            false,
            10000,
            ttl,
        );

        let task = TaskBuilder::new(
            BatchMode::TimeInterval,
            AggregationMode::Synchronous,
            VdafInstance::Prio3Count,
        )
        .with_time_precision(TimePrecision::from_seconds(100))
        .with_task_interval(Some(Interval::EMPTY))
        .build()
        .leader_view()
        .unwrap();

        assert!(task_aggregators.get(task.id()).await.unwrap().is_none());
        // We shouldn't have cached that last call.
        assert_eq!(task_aggregators.cache.entry_count(), 0);

        // A wild task appears!
        datastore.put_aggregator_task(&task).await.unwrap();
        let task_aggregator = task_aggregators.get(task.id()).await.unwrap().unwrap();
        assert_eq!(task_aggregator.task.id(), task.id());

        // Modify the task.
        let deactivate_at = DateTime::<Utc>::from_timestamp(100, 0).unwrap();
        datastore
            .run_unnamed_tx(|tx| {
                let task_id = *task.id();
                Box::pin(async move {
                    tx.set_task_deactivate_at(&task_id, Some(&deactivate_at))
                        .await
                        .unwrap();
                    Ok(())
                })
            })
            .await
            .unwrap();

        // At this point, the above change may or may not be reflected yet, because we've cached the
        // previous task.
        let task_aggregator = task_aggregators.get(task.id()).await.unwrap().unwrap();
        assert!(
            (task_aggregator.task.deactivate_at() == task.deactivate_at())
                || (task_aggregator.task.deactivate_at() == Some(deactivate_at))
        );

        // Unfortunately, because moka doesn't provide any facility for a fake clock, we have to
        // resort to sleeps to test TTL functionality.
        sleep(Duration::from_secs(1)).await;

        let task_aggregator = task_aggregators.get(task.id()).await.unwrap().unwrap();
        assert_eq!(task_aggregator.task.deactivate_at(), Some(deactivate_at));
    }

    #[tokio::test]
    async fn task_aggregator_cache_none() {
        install_test_trace_subscriber();
        let clock = MockClock::default();
        let ephemeral_datastore = ephemeral_datastore().await;
        let datastore = Arc::new(ephemeral_datastore.datastore(clock.clone()).await);

        let ttl = Duration::from_millis(500);
        let task_aggregators = TaskAggregatorCache::new(
            Arc::clone(&datastore),
            ReportWriteBatcher::new(
                Arc::clone(&datastore),
                TestRuntime::default(),
                100,                      // doesn't matter
                100,                      // doesn't matter
                Duration::from_secs(100), // doesn't matter
            ),
            true,
            10000,
            ttl,
        );

        let task = TaskBuilder::new(
            BatchMode::TimeInterval,
            AggregationMode::Synchronous,
            VdafInstance::Prio3Count,
        )
        .with_time_precision(TimePrecision::from_seconds(100))
        .with_task_interval(Some(Interval::EMPTY))
        .build()
        .leader_view()
        .unwrap();

        assert!(task_aggregators.get(task.id()).await.unwrap().is_none());

        // A wild task appears!
        datastore.put_aggregator_task(&task).await.unwrap();

        // Unfortunately, because moka doesn't provide any facility for a fake clock, we have to
        // resort to sleeps to test TTL functionality.
        sleep(Duration::from_secs(1)).await;

        // Now we should see it.
        let task_aggregator = task_aggregators.get(task.id()).await.unwrap().unwrap();
        assert_eq!(task_aggregator.task.id(), task.id());

        // Modify the task.
        let deactivate_at = DateTime::<Utc>::from_timestamp(100, 0).unwrap();
        datastore
            .run_unnamed_tx(|tx| {
                let task_id = *task.id();
                Box::pin(async move {
                    tx.set_task_deactivate_at(&task_id, Some(&deactivate_at))
                        .await
                        .unwrap();
                    Ok(())
                })
            })
            .await
            .unwrap();

        // At this point, the above change may or may not be reflected yet because we've cached the
        // previous value.
        let task_aggregator = task_aggregators.get(task.id()).await.unwrap().unwrap();
        assert!(
            (task_aggregator.task.deactivate_at() == task.deactivate_at())
                || (task_aggregator.task.deactivate_at() == Some(deactivate_at))
        );

        sleep(Duration::from_secs(1)).await;

        let task_aggregator = task_aggregators.get(task.id()).await.unwrap().unwrap();
        assert_eq!(task_aggregator.task.deactivate_at(), Some(deactivate_at));
    }
}
