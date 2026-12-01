use crate::cedar::engine::CedarEngine;

#[test]
fn run_policies_load_strictly() {
    CedarEngine::load(
        concat!(env!("CARGO_MANIFEST_DIR"), "/schema.cedarschema"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/run/policies"),
    )
    .unwrap();
}

#[test]
fn example_policies_load_strictly() {
    CedarEngine::load(
        concat!(env!("CARGO_MANIFEST_DIR"), "/schema.cedarschema"),
        concat!(env!("CARGO_MANIFEST_DIR"), "/examples/policies"),
    )
    .unwrap();
}
