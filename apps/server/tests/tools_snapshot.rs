//! Снапшот инструментов. Если тест упал — изменился набор инструментов, их описания или схемы.
//! Это защита от «отравления описаний» (tool description injection, CVE-2026-54140 и др.)
//! и от случайно выставленного наружу инструмента. Изменение должно быть осознанным:
//! проверь diff и обнови снапшот: `UPDATE_SNAPSHOT=1 cargo test -p taskdeck-server`.

use std::path::PathBuf;

#[test]
fn tools_match_snapshot() {
    let mut tools: Vec<serde_json::Value> = taskdeck_server::tool_list()
        .into_iter()
        .map(|t| serde_json::to_value(t).unwrap())
        .collect();
    tools.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let actual = serde_json::to_string_pretty(&tools).unwrap() + "\n";
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/tools.snapshot.json");
    if std::env::var("UPDATE_SNAPSHOT").is_ok() || !path.exists() {
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        expected, actual,
        "набор инструментов изменился — проверь и обнови снапшот"
    );
}
