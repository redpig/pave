//! A bitcoind on regtest behind [`L1`] and [`Faucet`], over its JSON-RPC.
//!
//! - [`Rpc`] is a small JSON-RPC client over plain HTTP: bitcoind listens on
//!   localhost, with a user and password or its cookie file.
//! - [`RpcChain`] follows the ramp's addresses in a watch-only wallet of its
//!   own, made fresh for each connection, so it reads the pool's deposits
//!   and unspent outputs, and the anchors paid from the ramp's fee output.
//!   A second wallet, `pave-faucet`, is the outside wallet: it pays deposits
//!   and mines.
//!
//! Point it at a node with `PAVE_BITCOIND_URL` (such as
//! `http://127.0.0.1:18443`) and either `PAVE_BITCOIND_AUTH` (`user:pass`)
//! or `PAVE_BITCOIND_COOKIE` (the cookie file's path). `ramp/regtest.sh`
//! starts a throwaway node and runs the ramp's tests against it.

use crate::chain::{anchors_in, deposits_in, ChainDeposit, Faucet, TxStatus, L1};
use crate::pool::Pool;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// A JSON-RPC client for bitcoind.
#[derive(Clone, Debug)]
pub struct Rpc {
    host: String,
    port: u16,
    path: String,
    auth: String,
}

fn base64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// A chunked HTTP body, decoded.
fn unchunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = vec![];
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or("a chunk without its size")?;
        let size = std::str::from_utf8(&b[..eol]).ok().and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok()).ok_or("a chunk size that isn't hex")?;
        b = &b[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(b.get(..size).ok_or("a chunk cut short")?);
        b = b.get(size + 2..).ok_or("a chunk cut short")?;
    }
}

impl Rpc {
    /// `url` is `http://host:port`, with a path if any.
    pub fn new(url: &str, user: &str, pass: &str) -> Result<Rpc, String> {
        let rest = url.strip_prefix("http://").ok_or("bitcoind's RPC is plain http://")?;
        let (hostport, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
        let (host, port) = hostport.rsplit_once(':').ok_or("the URL needs a port")?;
        Ok(Rpc { host: host.into(), port: port.parse().map_err(|_| "the port isn't a number")?, path, auth: base64(format!("{user}:{pass}").as_bytes()) })
    }

    /// From `PAVE_BITCOIND_URL` and `PAVE_BITCOIND_AUTH` or
    /// `PAVE_BITCOIND_COOKIE`; none if no URL is set.
    pub fn from_env() -> Result<Option<Rpc>, String> {
        let Ok(url) = std::env::var("PAVE_BITCOIND_URL") else { return Ok(None) };
        let auth = match (std::env::var("PAVE_BITCOIND_AUTH"), std::env::var("PAVE_BITCOIND_COOKIE")) {
            (Ok(a), _) => a,
            (_, Ok(path)) => std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?.trim().to_string(),
            _ => return Err("set PAVE_BITCOIND_AUTH (user:pass) or PAVE_BITCOIND_COOKIE".into()),
        };
        let (user, pass) = auth.split_once(':').ok_or("credentials are user:pass")?;
        Rpc::new(&url, user, pass).map(Some)
    }

    /// The same node, calling into one of its wallets.
    pub fn wallet(&self, name: &str) -> Rpc {
        Rpc { path: format!("/wallet/{name}"), ..self.clone() }
    }

    /// Call `method`; an RPC error comes back as its message and code.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "1.0", "id": "pave", "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect((self.host.as_str(), self.port)).map_err(|e| format!("bitcoind at {}:{}: {e}", self.host, self.port))?;
        s.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
        write!(s, "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", self.path, self.host, self.auth, body.len()).map_err(|e| e.to_string())?;
        let mut raw = vec![];
        s.read_to_end(&mut raw).map_err(|e| format!("{method}: {e}"))?;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("not an HTTP response")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("not an HTTP response")?;
        if status == 401 || status == 403 {
            return Err("bitcoind refused the credentials".into());
        }
        let body = if head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked")) { unchunk(&raw[split + 4..])? } else { raw[split + 4..].to_vec() };
        let v: Value = serde_json::from_slice(&body).map_err(|_| format!("{method}: HTTP {status}, and not JSON"))?;
        match &v["error"] {
            Value::Null => Ok(v["result"].clone()),
            e => Err(format!("{method}: {} ({})", e["message"].as_str().unwrap_or("?"), e["code"])),
        }
    }
}

fn sats(btc: &Value) -> Result<u64, String> {
    let f = btc.as_f64().ok_or("an amount that isn't a number")?;
    Amount::from_btc(f).map(|a| a.to_sat()).map_err(|e| e.to_string())
}

fn btc(sats: u64) -> String {
    format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000)
}

/// A bitcoind on regtest, following the addresses it's asked to.
pub struct RpcChain {
    node: Rpc,
    faucet: Rpc,
    watch: Rpc,
    watch_name: String,
    mine_to: String,
}

impl RpcChain {
    /// Connect, make the watch-only wallet, and fund the faucet if it needs it.
    pub fn connect(node: Rpc) -> Result<RpcChain, String> {
        let chain = node.call("getblockchaininfo", json!([]))?;
        if chain["chain"] != "regtest" {
            return Err(format!("this drives regtest, not {}", chain["chain"]));
        }
        let loaded = node.call("listwallets", json!([]))?;
        if !loaded.as_array().is_some_and(|w| w.iter().any(|n| n == "pave-faucet")) && node.call("loadwallet", json!(["pave-faucet"])).is_err() {
            node.call("createwallet", json!(["pave-faucet"]))?;
        }
        let faucet = node.wallet("pave-faucet");
        let mine_to = faucet.call("getnewaddress", json!(["", "bech32m"]))?.as_str().ok_or("no address")?.to_string();
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let watch_name = format!("pave-watch-{}-{nanos}", std::process::id());
        // A watch-only descriptor wallet: no keys, blank, no passphrase, no avoid-reuse, descriptors.
        node.call("createwallet", json!([watch_name, true, true, "", false, true]))?;
        let c = RpcChain { watch: node.wallet(&watch_name), faucet, node, watch_name, mine_to };
        if sats(&c.faucet.call("getbalances", json!([]))?["mine"]["trusted"])? < 100_000_000 {
            c.node.call("generatetoaddress", json!([101, c.mine_to]))?;
        }
        Ok(c)
    }

    fn address(spk: &ScriptBuf) -> Result<String, String> {
        Ok(Address::from_script(spk, Network::Regtest).map_err(|e| format!("{e}"))?.to_string())
    }

    fn tx(&self, txid: &str) -> Result<(Transaction, u32), String> {
        let t = self.watch.call("gettransaction", json!([txid, true]))?;
        let tx = deserialize_hex(t["hex"].as_str().ok_or("no transaction hex")?).map_err(|e| e.to_string())?;
        Ok((tx, t["confirmations"].as_i64().unwrap_or(0).max(0) as u32))
    }

    /// Each transaction the watch wallet has seen.
    fn txids(&self) -> Result<BTreeSet<String>, String> {
        let list = self.watch.call("listtransactions", json!(["*", 1_000_000, 0, true]))?;
        Ok(list.as_array().into_iter().flatten().filter_map(|e| e["txid"].as_str().map(String::from)).collect())
    }
}

impl Drop for RpcChain {
    fn drop(&mut self) {
        let _ = self.node.call("unloadwallet", json!([self.watch_name]));
    }
}

impl L1 for RpcChain {
    fn height(&self) -> Result<u64, String> {
        self.node.call("getblockcount", json!([]))?.as_u64().ok_or("a height that isn't a number".into())
    }

    fn deposits(&self, pool: &ScriptBuf) -> Result<Vec<ChainDeposit>, String> {
        let mut out = vec![];
        for id in self.txids()? {
            let (tx, conf) = self.tx(&id)?;
            out.extend(deposits_in(&tx, pool, conf));
        }
        Ok(out)
    }

    fn utxos(&self, spk: &ScriptBuf) -> Result<Vec<(OutPoint, TxOut, u32)>, String> {
        let list = self.watch.call("listunspent", json!([1, 9_999_999, [Self::address(spk)?], true]))?;
        let mut out = vec![];
        for u in list.as_array().into_iter().flatten() {
            let txid: Txid = u["txid"].as_str().ok_or("no txid")?.parse().map_err(|e| format!("{e}"))?;
            let vout = u["vout"].as_u64().ok_or("no vout")? as u32;
            let conf = u["confirmations"].as_u64().ok_or("no confirmations")? as u32;
            out.push((OutPoint { txid, vout }, TxOut { value: Amount::from_sat(sats(&u["amount"])?), script_pubkey: spk.clone() }, conf));
        }
        Ok(out)
    }

    fn status(&self, txid: &Txid) -> Result<TxStatus, String> {
        if let Ok(t) = self.watch.call("gettransaction", json!([txid.to_string(), true])) {
            if t["confirmations"].as_i64().unwrap_or(0) > 0 {
                return Ok(TxStatus::Confirmed(t["confirmations"].as_i64().unwrap() as u32));
            }
        }
        Ok(if self.node.call("getmempoolentry", json!([txid.to_string()])).is_ok() { TxStatus::Mempool } else { TxStatus::Gone })
    }

    fn fee_rate(&self) -> Result<Option<u64>, String> {
        // BTC per 1,000 vbytes, when the node has seen enough to say.
        let e = self.node.call("estimatesmartfee", json!([6]))?;
        Ok(e["feerate"].as_f64().map(|f| (f * 100_000.0).ceil() as u64))
    }

    fn broadcast(&mut self, tx: Transaction) -> Result<Txid, String> {
        self.node.call("sendrawtransaction", json!([serialize_hex(&tx)]))?.as_str().ok_or("no txid")?.parse().map_err(|e| format!("{e}"))
    }

    fn anchors(&self) -> Result<Vec<(u64, [u8; 32])>, String> {
        let mut out = vec![];
        for id in self.txids()? {
            let (tx, conf) = self.tx(&id)?;
            if conf > 0 {
                out.extend(anchors_in(&tx));
            }
        }
        Ok(out)
    }
}

impl Faucet for RpcChain {
    fn watch(&mut self, pool: &Pool) -> Result<(), String> {
        self.watch_spk(&pool.script_pubkey())
    }

    fn watch_spk(&mut self, spk: &ScriptBuf) -> Result<(), String> {
        let desc = format!("addr({})", Self::address(spk)?);
        let info = self.node.call("getdescriptorinfo", json!([desc]))?;
        let full = format!("{desc}#{}", info["checksum"].as_str().ok_or("no checksum")?);
        let r = self.watch.call("importdescriptors", json!([[{"desc": full, "timestamp": "now"}]]))?;
        match r[0]["success"].as_bool() {
            Some(true) => Ok(()),
            _ => Err(format!("importdescriptors: {}", r[0]["error"])),
        }
    }

    fn pay(&mut self, to: ScriptBuf, sats: u64, data: Option<&[u8]>) -> Result<Txid, String> {
        let mut outputs = vec![json!({ Self::address(&to)?: btc(sats) })];
        if let Some(d) = data {
            outputs.push(json!({ "data": d.iter().map(|b| format!("{b:02x}")).collect::<String>() }));
        }
        let raw = self.faucet.call("createrawtransaction", json!([[], outputs]))?;
        let funded = self.faucet.call("fundrawtransaction", json!([raw, {"fee_rate": 2}]))?;
        let signed = self.faucet.call("signrawtransactionwithwallet", json!([funded["hex"]]))?;
        if signed["complete"] != true {
            return Err("the faucet couldn't sign its payment".into());
        }
        self.node.call("sendrawtransaction", json!([signed["hex"]]))?.as_str().ok_or("no txid")?.parse().map_err(|e| format!("{e}"))
    }

    fn mine(&mut self, n: u64) -> Result<(), String> {
        self.node.call("generatetoaddress", json!([n, self.mine_to])).map(|_| ())
    }

    fn received(&self, spk: &ScriptBuf) -> Result<u64, String> {
        sats(&self.watch.call("getreceivedbyaddress", json!([Self::address(spk)?, 1]))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Serve one canned response; return the request as received.
    fn serve(response: &'static [u8]) -> (Rpc, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // Read the whole request, so closing doesn't reset the connection.
            let mut req = vec![];
            let mut buf = [0; 4096];
            loop {
                let n = s.read(&mut buf).unwrap();
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                    if body.len() >= len {
                        break;
                    }
                }
            }
            s.write_all(response).unwrap();
            String::from_utf8_lossy(&req).into_owned()
        });
        (Rpc::new(&format!("http://127.0.0.1:{port}"), "u", "p").unwrap(), h)
    }

    #[test]
    fn base64_as_http_wants() {
        assert_eq!(base64(b"u:p"), "dTpw");
        assert_eq!(base64(b"pave:pave"), "cGF2ZTpwYXZl");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b""), "");
    }

    #[test]
    fn urls() {
        assert!(Rpc::new("https://x:1", "u", "p").is_err());
        assert!(Rpc::new("http://x", "u", "p").is_err());
        assert!(Rpc::new("http://x:y", "u", "p").is_err());
        let r = Rpc::new("http://x:18443/wallet/a", "u", "p").unwrap();
        assert_eq!((r.host.as_str(), r.port, r.path.as_str()), ("x", 18443, "/wallet/a"));
        assert_eq!(r.wallet("b").path, "/wallet/b");
    }

    #[test]
    fn a_call_and_its_result() {
        let (rpc, h) = serve(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 39\r\n\r\n{\"result\":101,\"error\":null,\"id\":\"pave\"}");
        assert_eq!(rpc.wallet("w").call("getblockcount", json!([])).unwrap(), json!(101));
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /wallet/w HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Authorization: Basic dTpw\r\n"));
        let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!((body["method"].as_str(), &body["params"]), (Some("getblockcount"), &json!([])));
    }

    #[test]
    fn chunked_errors_and_refusals() {
        let (rpc, _) = serve(b"HTTP/1.1 500 Internal Server Error\r\nTransfer-Encoding: chunked\r\n\r\n19\r\n{\"result\":null,\"error\":{\"\r\n2d\r\ncode\":-26,\"message\":\"min relay fee not met\"}}\r\n0\r\n\r\n");
        assert_eq!(rpc.call("sendrawtransaction", json!([])).unwrap_err(), "sendrawtransaction: min relay fee not met (-26)");
        let (rpc, _) = serve(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(rpc.call("getblockcount", json!([])).unwrap_err(), "bitcoind refused the credentials");
        let (rpc, _) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno");
        assert!(rpc.call("getblockcount", json!([])).unwrap_err().contains("not JSON"));
        assert!(unchunk(b"zz\r\n").is_err());
        assert!(unchunk(b"5\r\nab").is_err());
    }

    #[test]
    fn fee_estimates() {
        let chain = |r: &'static [u8]| {
            let (rpc, _) = serve(r);
            RpcChain { node: rpc.clone(), faucet: rpc.clone(), watch: rpc, watch_name: "w".into(), mine_to: "a".into() }
        };
        // 0.00012 BTC per 1,000 vbytes is 12 sats a vbyte.
        let c = chain(b"HTTP/1.1 200 OK\r\nContent-Length: 61\r\n\r\n{\"result\":{\"feerate\":0.00012,\"blocks\":6},\"error\":null,\"id\":1}");
        assert_eq!(c.fee_rate().unwrap(), Some(12));
        std::mem::forget(c);
        let c = chain(b"HTTP/1.1 200 OK\r\nContent-Length: 74\r\n\r\n{\"result\":{\"errors\":[\"Insufficient data\"],\"blocks\":0},\"error\":null,\"id\":1}");
        assert_eq!(c.fee_rate().unwrap(), None, "no estimate on a quiet regtest");
        std::mem::forget(c);
    }

    #[test]
    fn amounts() {
        assert_eq!(btc(5_000), "0.00005000");
        assert_eq!(btc(123_456_789), "1.23456789");
        assert_eq!(sats(&json!(0.00099)).unwrap(), 99_000);
        assert_eq!(sats(&json!(50.0)).unwrap(), 5_000_000_000);
        assert!(sats(&json!("1")).is_err());
    }
}
