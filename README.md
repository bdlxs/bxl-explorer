# BXL Explorer

Block explorer of BDLXS (BXL), online at https://explorer.bdl-pool.com

It is a modified version of [mempool](https://github.com/mempool/mempool) v3.3.3, changed in December 2026 for the BXL coin. This project is not affiliated with, nor endorsed by, Mempool Space K.K. "mempool" and its logos are their trademarks and are not used as the name of this explorer.

## What changed

- BXL addresses, units, supply, rewards and maturity.
- Blocks show their algorithm: BXL alternates SHA-256d and RandomX.
- Hashrate and difficulty charts follow the SHA-256d blocks only.
- Fiat prices, Lightning, Liquid, testnets and paid services are off.
- Own colours, logo and French texts.

## Folders

- `backend/`, `frontend/`, `rust/`: the explorer.
- `bridge/`: `pont.py` connects to a BXL node and answers like Esplora and Bitcoin Core, which is what the backend expects. Python 3, standard library only.
- `bxl/`: example settings, the list of pools, and `serveur.mjs`, a small web server for the pages.

The first commit is the original mempool v3.3.3, so `git diff` against it shows every change.

## Run it

1. Start a [BXL node](https://github.com/bdlxs/bdlxs).
2. `python3 bridge/pont.py --p2p 127.0.0.1:39735 --rpc 127.0.0.1:39736 --listen 127.0.0.1:3390 --pending pending.json`
3. Create a MariaDB database, copy `bxl/mempool-config.json` and fill in its password.
4. In `backend/`: `npm ci && npm run build`, then `MEMPOOL_CONFIG_FILE=/path/config.json node dist/index.js`
5. In `frontend/`: `npm ci && NODE_OPTIONS=--max-old-space-size=4096 npm run build`
6. `node bxl/serveur.mjs frontend/dist/mempool/browser`, then open http://127.0.0.1:3392

## License

GNU Affero General Public License v3.0, like mempool. See [LICENSE](LICENSE) and [COPYING.md](COPYING.md).
