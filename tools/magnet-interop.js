// Magnet interop proof: a real third-party BitTorrent client
// (webtorrent -- the same client upstream GitTorrent was built on)
// resolves a gittorrent magnet (DHT discovery + BEP 9 ut_metadata +
// BEP 3 piece download) and lands the packfile on disk.
//
// Usage: node magnet-interop.js <magnet-uri> <bootstrap-host:port> <out-file>
// Requires the upstream dependency tree, i.e. NODE_PATH pointing at
// third-party-tools/gittorrent/node_modules (documented in the docs;
// bench-scoped third-party setup, not part of the port).

const fs = require('fs')
const WebTorrent = require('webtorrent')

const magnet = process.argv[2]
const bootstrap = process.argv[3] // e.g. "127.0.0.1:39572"
const outFile = process.argv[4]

if (!magnet || !bootstrap || !outFile) {
  console.error('usage: node magnet-interop.js <magnet> <bootstrap-host:port> <out-file>')
  process.exit(2)
}

const client = new WebTorrent({ dht: { bootstrap: [bootstrap] }, tracker: false })
let finished = false

const t0 = Date.now()
client.add(magnet, function (torrent) {
  console.error('interop: torrent metadata resolved; files:', torrent.files.length)
  const rs = torrent.files[0].createReadStream()
  const ws = fs.createWriteStream(outFile)
  rs.pipe(ws)
  ws.on('finish', function () {
    finished = true
    console.error('interop: download complete in', Date.now() - t0, 'ms')
    client.destroy(function () { process.exit(0) })
  })
})

client.on('error', function (err) {
  console.error('interop: client error:', err.message)
})

setTimeout(function () {
  if (finished) return
  console.error('interop: TIMED OUT after 45s')
  client.destroy(function () { process.exit(3) })
}, 45_000)
