//! The fraudster paths of `examples/fraudsters.rs`, run quietly: each
//! asserts where it's caught and who pays, so a check broken along any of
//! them fails here.

#[allow(dead_code)]
#[path = "../examples/fraudsters.rs"]
mod fraudsters;

#[test]
fn fraudster_paths() {
    assert_eq!(fraudsters::run(false).len(), 9);
}
