//! Per-Skill, Per-Group & Per-Task Context/Token Savings ROI Telemetry (v7.0.0).
//!
//! Uses a fast lock-light `bytes / 4` token estimator across 3 primary context-compression surfaces:
//! - `bm25_typegen`: Full catalog `.d.ts` vs. BM25-filtered `.d.ts` (`get_codemode_types`)
//! - `projection`: Unprojected JSON response vs. `_projection`-filtered JSON (`invoke_tool`)
//! - `codemode`: Aggregate upstream intermediate tool bytes vs. compact final script return bytes

use crate::json::JsonValue;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

/// Fast deterministic token count estimator (`ceil(bytes / 4)`).
#[inline]
pub fn estimate_tokens(bytes: usize) -> u64 {
    if bytes == 0 {
        0
    } else {
        ((bytes as u64).saturating_add(3)) / 4
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenSavingsBucket {
    pub raw_tokens: u64,
    pub emitted_tokens: u64,
    pub saved_tokens: u64,
    pub calls: u64,
}

impl TokenSavingsBucket {
    fn add(&mut self, raw: u64, emitted: u64) {
        self.raw_tokens = self.raw_tokens.saturating_add(raw);
        self.emitted_tokens = self.emitted_tokens.saturating_add(emitted);
        self.saved_tokens = self
            .saved_tokens
            .saturating_add(raw.saturating_sub(emitted));
        self.calls = self.calls.saturating_add(1);
    }

    pub fn savings_percent(&self) -> f64 {
        if self.raw_tokens == 0 {
            0.0
        } else {
            ((self.saved_tokens as f64) / (self.raw_tokens as f64)) * 100.0
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "raw_tokens": self.raw_tokens as i64,
            "emitted_tokens": self.emitted_tokens as i64,
            "saved_tokens": self.saved_tokens as i64,
            "savings_percent": (self.savings_percent() * 100.0).round() / 100.0,
            "calls": self.calls as i64
        })
    }
}

const SHARDS: usize = 8;

#[derive(Default)]
struct BucketShard {
    map: RwLock<BTreeMap<String, TokenSavingsBucket>>,
}

impl BucketShard {
    fn record(&self, key: &str, raw: u64, emitted: u64) {
        if let Ok(mut guard) = self.map.write() {
            guard.entry(key.to_string()).or_default().add(raw, emitted);
        }
    }

    fn snapshot(&self) -> BTreeMap<String, TokenSavingsBucket> {
        self.map.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.map.write() {
            guard.clear();
        }
    }
}

fn shard_idx(key: &str) -> usize {
    let mut h: u64 = 14695981039346656037;
    for b in key.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    (h as usize) % SHARDS
}

pub struct TokenSavingsTracker {
    total_raw: AtomicU64,
    total_emitted: AtomicU64,
    total_saved: AtomicU64,
    total_calls: AtomicU64,
    by_surface: [BucketShard; SHARDS],
    by_group: [BucketShard; SHARDS],
    by_skill: [BucketShard; SHARDS],
    by_task: [BucketShard; SHARDS],
}

impl Default for TokenSavingsTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenSavingsTracker {
    pub fn new() -> Self {
        Self {
            total_raw: AtomicU64::new(0),
            total_emitted: AtomicU64::new(0),
            total_saved: AtomicU64::new(0),
            total_calls: AtomicU64::new(0),
            by_surface: std::array::from_fn(|_| BucketShard::default()),
            by_group: std::array::from_fn(|_| BucketShard::default()),
            by_skill: std::array::from_fn(|_| BucketShard::default()),
            by_task: std::array::from_fn(|_| BucketShard::default()),
        }
    }

    /// Records a context/token compression observation across surface, group, skill, and task dimensions.
    pub fn record(
        &self,
        surface: &str,
        group_slug: Option<&str>,
        skill_slug: Option<&str>,
        task_id: Option<&str>,
        raw_bytes: usize,
        emitted_bytes: usize,
    ) {
        let raw_tok = estimate_tokens(raw_bytes);
        let emitted_tok = estimate_tokens(emitted_bytes);
        let saved_tok = raw_tok.saturating_sub(emitted_tok);

        self.total_raw.fetch_add(raw_tok, Ordering::Relaxed);
        self.total_emitted.fetch_add(emitted_tok, Ordering::Relaxed);
        self.total_saved.fetch_add(saved_tok, Ordering::Relaxed);
        self.total_calls.fetch_add(1, Ordering::Relaxed);

        let surf_key = if surface.is_empty() { "other" } else { surface };
        self.by_surface[shard_idx(surf_key)].record(surf_key, raw_tok, emitted_tok);

        let grp_key = group_slug.filter(|s| !s.is_empty()).unwrap_or("global");
        self.by_group[shard_idx(grp_key)].record(grp_key, raw_tok, emitted_tok);

        if let Some(sk) = skill_slug.filter(|s| !s.is_empty()) {
            self.by_skill[shard_idx(sk)].record(sk, raw_tok, emitted_tok);
        }
        if let Some(tid) = task_id.filter(|s| !s.is_empty()) {
            self.by_task[shard_idx(tid)].record(tid, raw_tok, emitted_tok);
        }
    }

    fn merge_shards(shards: &[BucketShard; SHARDS]) -> BTreeMap<String, TokenSavingsBucket> {
        let mut out = BTreeMap::new();
        for s in shards {
            for (k, v) in s.snapshot() {
                let entry: &mut TokenSavingsBucket = out.entry(k).or_default();
                entry.raw_tokens = entry.raw_tokens.saturating_add(v.raw_tokens);
                entry.emitted_tokens = entry.emitted_tokens.saturating_add(v.emitted_tokens);
                entry.saved_tokens = entry.saved_tokens.saturating_add(v.saved_tokens);
                entry.calls = entry.calls.saturating_add(v.calls);
            }
        }
        out
    }

    pub fn snapshot_json(&self) -> JsonValue {
        let raw = self.total_raw.load(Ordering::Relaxed);
        let emitted = self.total_emitted.load(Ordering::Relaxed);
        let saved = self.total_saved.load(Ordering::Relaxed);
        let calls = self.total_calls.load(Ordering::Relaxed);
        let pct = if raw == 0 {
            0.0
        } else {
            (((saved as f64) / (raw as f64)) * 10_000.0).round() / 100.0
        };

        let map_to_json = |m: BTreeMap<String, TokenSavingsBucket>| -> JsonValue {
            let mut obj = JsonValue::object();
            for (k, v) in m {
                obj.insert(&k, v.to_json());
            }
            obj
        };

        json!({
            "raw_tokens": raw as i64,
            "emitted_tokens": emitted as i64,
            "saved_tokens": saved as i64,
            "savings_percent": pct,
            "calls": calls as i64,
            "by_surface": map_to_json(Self::merge_shards(&self.by_surface)),
            "by_group": map_to_json(Self::merge_shards(&self.by_group)),
            "by_skill": map_to_json(Self::merge_shards(&self.by_skill)),
            "by_task": map_to_json(Self::merge_shards(&self.by_task))
        })
    }

    /// Formats Prometheus exposition metrics for `/metrics`.
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP omni_tokens_raw_total Estimated raw input/intermediate tokens before OmniMCP compression.\n");
        out.push_str("# TYPE omni_tokens_raw_total counter\n");
        out.push_str(
            "# HELP omni_tokens_emitted_total Estimated compact tokens emitted to the LLM.\n",
        );
        out.push_str("# TYPE omni_tokens_emitted_total counter\n");
        out.push_str("# HELP omni_tokens_saved_total Estimated tokens saved by BM25 typegen, _projection, and Code Mode.\n");
        out.push_str("# TYPE omni_tokens_saved_total counter\n");

        for (surface, b) in Self::merge_shards(&self.by_surface) {
            out.push_str(&format!(
                "omni_tokens_raw_total{{surface=\"{}\"}} {}\n",
                surface, b.raw_tokens
            ));
            out.push_str(&format!(
                "omni_tokens_emitted_total{{surface=\"{}\"}} {}\n",
                surface, b.emitted_tokens
            ));
            out.push_str(&format!(
                "omni_tokens_saved_total{{surface=\"{}\"}} {}\n",
                surface, b.saved_tokens
            ));
        }
        for (group, b) in Self::merge_shards(&self.by_group) {
            out.push_str(&format!(
                "omni_tokens_raw_total{{group=\"{}\"}} {}\n",
                group, b.raw_tokens
            ));
            out.push_str(&format!(
                "omni_tokens_emitted_total{{group=\"{}\"}} {}\n",
                group, b.emitted_tokens
            ));
            out.push_str(&format!(
                "omni_tokens_saved_total{{group=\"{}\"}} {}\n",
                group, b.saved_tokens
            ));
        }
        out
    }

    pub fn reset(&self) {
        self.total_raw.store(0, Ordering::Relaxed);
        self.total_emitted.store(0, Ordering::Relaxed);
        self.total_saved.store(0, Ordering::Relaxed);
        self.total_calls.store(0, Ordering::Relaxed);
        for s in &self.by_surface {
            s.clear();
        }
        for s in &self.by_group {
            s.clear();
        }
        for s in &self.by_skill {
            s.clear();
        }
        for s in &self.by_task {
            s.clear();
        }
    }
}

static GLOBAL_TOKEN_SAVINGS: OnceLock<TokenSavingsTracker> = OnceLock::new();

pub fn global_token_savings() -> &'static TokenSavingsTracker {
    GLOBAL_TOKEN_SAVINGS.get_or_init(TokenSavingsTracker::new)
}
