// Bench-only DHT swarm anchor for the upstream GitTorrent scenario.
//
// Upstream ships no bootstrap-only mode: every gittorrentd *is* a full
// daemon gated on DHT `ready`, and its in-process WebTorrent piece
// swarm can only rendezvous with peers through the shared DHT bootstrap
// nodes configured in .gittorrentrc. So the benchmark gives the
// upstream scenario what a deployed 2015 setup would have had: one
// plain bootstrap node built from upstream's own bittorrent-dht fork.
//
// The Zig scenario does not use this file -- the Zig daemon itself is
// the swarm anchor (same shape as its e2e.sh).
//
// Usage: node bench-upstream-anchor.js <port> [bind-addr]
// Prints `anchor: listening <addr>:<port>` on a successful bind, exits
// non-zero on failure. The harness assigns the port; this binds it.
const DHT = require('bittorrent-dht')
const port = parseInt(process.argv[2], 10)
const addr = process.argv[3] || '127.0.0.1'
if (!port) {
  console.error('anchor: usage: node bench-upstream-anchor.js <port>')
  process.exit(1)
}
const dht = new DHT({ bootstrap: [] })   // empty bootstrap: swarm root
dht.on('error', function (err) {
  console.error('anchor: fatal ' + err.message)
  process.exit(1)
})
dht.listen(port, addr, function () {
  // print the REQUESTED port (this fork's listeningPort is undefined in
  // the listen callback) -- failure is reported by the error handler.
  console.log('anchor: listening ' + addr + ':' + port)
})
