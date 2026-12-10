use super::{Record, Summary};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Key = (i64, String, String, String);
#[derive(Default)]
pub(super) struct History {
    daily: BTreeMap<Key, Summary>,
    hourly: BTreeMap<Key, Summary>,
}
impl History {
    pub(super) fn add(&mut self, record: &Record) {
        let key = |interval| {
            (
                record.at / interval * interval,
                record.model.clone(),
                record.operation.clone(),
                record.policy.clone(),
            )
        };
        self.daily.entry(key(86400)).or_default().add(record);
        self.hourly.entry(key(3600)).or_default().add(record);
    }
    pub(super) fn finish(self, summaries: &mut [Value]) -> Vec<Value> {
        for row in summaries.iter_mut() {
            let key = (
                row["day"].as_i64().unwrap_or(0),
                row["model"].as_str().unwrap_or("").to_owned(),
                row["operation"].as_str().unwrap_or("").to_owned(),
                row["policy"].as_str().unwrap_or("").to_owned(),
            );
            // Older summaries have no status split; recover it only from a complete retained day.
            if let Some(detail) = self.daily.get(&key)
                && row["metrics"]["classified"].as_u64().unwrap_or(0) < detail.count
                && row["metrics"]["count"].as_u64() == Some(detail.count)
            {
                row["metrics"]["classified"] = json!(detail.classified);
                row["metrics"]["rejected"] = json!(detail.rejected);
                row["metrics"]["service_errors"] = json!(detail.service_errors);
            }
        }
        self.hourly.into_iter().filter(|((at, model, operation, policy), _)| {
                let day = at / 86400 * 86400;
                let key = (day, model.clone(), operation.clone(), policy.clone());
                self.daily.get(&key).is_some_and(|detail| summaries.iter().any(|row| row["day"].as_i64() == Some(day) && row["model"] == *model && row["operation"] == *operation && row["policy"] == *policy && row["metrics"]["count"].as_u64() == Some(detail.count)))
            }).map(|((at, model, operation, policy), metrics)| json!({"day":at,"model":model,"operation":operation,"policy":policy,"metrics":metrics})).collect()
    }
}
