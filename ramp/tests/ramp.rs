//! The ramp end to end on a chain with regtest's rules in memory.

mod common;

#[test]
fn sats_in_credit_around_sats_out() {
    common::scenario("sim", &mut pave_ramp::chain::SimChain::new());
}

#[test]
fn visitors_for_a_night() {
    common::visitors("sim", &mut pave_ramp::chain::SimChain::new());
}

#[test]
fn fees_rise_and_fall() {
    common::fees(&mut pave_ramp::chain::SimChain::new());
}
