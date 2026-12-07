use std::mem::{size_of, size_of_val};
use std::sync::{Arc, Mutex};

use crate::json::JsonValue;

mod writer;

pub const MAX_CATALOG_BYTES: usize = 64 * 1024 * 1024;

/// Cumulative discovery and projection allowance, shared by every server in a mount.
#[derive(Clone)]
pub struct CatalogBudget(Arc<Mutex<usize>>);

impl Default for CatalogBudget {
    fn default() -> Self {
        Self::with_limit(MAX_CATALOG_BYTES)
    }
}

impl CatalogBudget {
    pub fn with_limit(limit: usize) -> Self {
        Self(Arc::new(Mutex::new(limit)))
    }

    pub fn remaining(&self) -> usize {
        *self.0.lock().unwrap()
    }

    pub fn charge(&self, bytes: usize) -> Result<(), String> {
        let mut remaining = self.0.lock().unwrap();
        *remaining = remaining
            .checked_sub(bytes)
            .ok_or_else(|| "catalog exceeds mount byte limit".to_string())?;
        Ok(())
    }

    /// Account for the decoded entries and both retained copies of a next cursor
    /// (the pagination set and the next request) before extending either collection.
    pub fn charge_page(&self, batch: &[JsonValue], cursor: Option<&String>) -> Result<(), String> {
        let slots = size_of_val(batch).saturating_mul(2);
        let mut bytes = batch
            .iter()
            .fold(slots, |n, v| n.saturating_add(heap_bytes(v)));
        if let Some(cursor) = cursor {
            let copy = size_of::<String>().saturating_add(cursor.capacity());
            bytes = bytes.saturating_add(copy.saturating_mul(2));
        }
        self.charge(bytes)
    }
}

fn heap_bytes(value: &JsonValue) -> usize {
    match value {
        JsonValue::Str(s) => s.capacity(),
        JsonValue::Array(items) => {
            let slots = items.capacity().saturating_mul(size_of::<JsonValue>());
            items
                .iter()
                .fold(slots, |n, v| n.saturating_add(heap_bytes(v)))
        }
        JsonValue::Object(fields) => {
            let slot = size_of::<(String, JsonValue)>() + size_of::<usize>();
            let slots = fields
                .len()
                .saturating_mul(2)
                .saturating_add(if fields.is_empty() { 0 } else { 12 });
            fields
                .iter()
                .fold(slots.saturating_mul(slot), |n, (key, v)| {
                    n.saturating_add(key.capacity())
                        .saturating_add(heap_bytes(v))
                })
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Float(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn charges_are_shared_and_failed_reservations_preserve_the_remainder() {
        let budget = CatalogBudget::with_limit(20);
        let other = budget.clone();
        budget.charge(12).unwrap();
        assert!(other.charge(usize::MAX).is_err());
        other.charge(8).unwrap();
        assert_eq!(budget.remaining(), 0);
        assert!(budget.charge(1).is_err());
    }

    #[test]
    fn page_cost_includes_decoded_structure_strings_and_cursors() {
        let budget = CatalogBudget::default();
        let batch = [json!({"sections": ["a", null]})];
        budget.charge_page(&batch, None).unwrap();
        let entries_cost = MAX_CATALOG_BYTES - budget.remaining();
        assert!(entries_cost > size_of_val(&batch) + "sections".len() + 1);
        let cursor = String::from("page-two");
        let cursor_cost = 2 * (size_of::<String>() + cursor.capacity());
        let exact = CatalogBudget::with_limit(entries_cost + cursor_cost);
        exact.charge_page(&batch, Some(&cursor)).unwrap();
        assert_eq!(exact.remaining(), 0);
        let short = CatalogBudget::with_limit(entries_cost + cursor_cost - 1);
        assert!(short.charge_page(&batch, Some(&cursor)).is_err());
        assert_eq!(short.remaining(), entries_cost + cursor_cost - 1);
    }
}
