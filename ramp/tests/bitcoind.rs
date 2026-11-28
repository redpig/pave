//! The ramp end to end on a bitcoind: the same scenario as `tests/ramp.rs`,
//! with Bitcoin's own script interpreter, mempool and wallet. Run it with
//! `ramp/regtest.sh`, or point `PAVE_BITCOIND_URL` and `PAVE_BITCOIND_AUTH`
//! (or `PAVE_BITCOIND_COOKIE`) at a regtest node and run the ignored tests.

mod common;

use pave_ramp::bitcoind::{Rpc, RpcChain};

#[test]
#[ignore = "needs a bitcoind on regtest: ramp/regtest.sh"]
fn sats_in_credit_around_sats_out_on_regtest() {
    let rpc = Rpc::from_env().unwrap().expect("set PAVE_BITCOIND_URL, or run ramp/regtest.sh");
    let mut chain = RpcChain::connect(rpc).unwrap();
    common::scenario("regtest", &mut chain);
}

#[test]
#[ignore = "needs a bitcoind on regtest: ramp/regtest.sh"]
fn visitors_for_a_night_on_regtest() {
    let rpc = Rpc::from_env().unwrap().expect("set PAVE_BITCOIND_URL, or run ramp/regtest.sh");
    let mut chain = RpcChain::connect(rpc).unwrap();
    common::visitors("regtest", &mut chain);
}
