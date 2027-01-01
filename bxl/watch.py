"""Observatoire BXL. RPC local en lecture seule, sans dépendance externe."""
import argparse
import collections
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time

DAY = 86400
ALGOS = ("SHA-256d", "RandomX")
UNKNOWN = "Non attribué"
HEX = re.compile("[0-9a-f]{64}")
ID = re.compile(r"(?:[a-z0-9][a-z0-9-]{1,22}[a-z0-9]|rodb2008\.com)")
ERRORS = (OSError, ValueError, KeyError, TypeError, http.client.HTTPException, sqlite3.Error)


def read_json(response, limit=200000):
    data = response.read(limit + 1)
    if response.status != 200 or len(data) > limit:
        raise ValueError("Réponse HTTP invalide")
    return json.loads(data)


def node(port):
    if not 1 <= port <= 65535:
        raise ValueError("Port local invalide")

    def call(method, *params):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        try:
            body = json.dumps(dict(id=1, method=method, params=params))
            conn.request("POST", "/", body, {"Content-Type": "application/json"})
            result = read_json(conn.getresponse())
            if result.get("error"):
                raise ValueError("Erreur RPC " + method)
            return result["result"]
        finally:
            conn.close()
    return call


def attest(domain, pool_id):
    # Domaines choisis par l'administrateur, jamais fournis par les blocs. Pas de redirection.
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,63}", domain):
        raise ValueError("Domaine invalide")
    conn = http.client.HTTPSConnection(domain, timeout=5)
    try:
        conn.request("GET", "/.well-known/bxl-pool.json")
        data = read_json(conn.getresponse(), 32768)
        if data["id"] != pool_id or not isinstance(data["blocks"], list):
            raise ValueError("Attestation non conforme")
        return {h for h in data["blocks"] if isinstance(h, str) and HEX.fullmatch(h)}
    finally:
        conn.close()


def publish(file, report):
    with tempfile.NamedTemporaryFile("w", dir=file.parent, delete=False) as f:
        json.dump(report, f, ensure_ascii=False, allow_nan=False)
    os.chmod(f.name, 0o644)
    os.replace(f.name, file)


class FinalityConflict(ValueError):
    """Le dernier bloc finalisé conservé localement a changé."""


def init(db):
    db.execute("CREATE TABLE IF NOT EXISTS checkpoint (height INTEGER PRIMARY KEY, hash TEXT)")
    db.execute("""CREATE TABLE IF NOT EXISTS blocks (
        height INTEGER PRIMARY KEY, hash TEXT NOT NULL, stamp INTEGER NOT NULL,
        algo TEXT NOT NULL, work TEXT NOT NULL, pool TEXT, domain TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS rates (
        algo TEXT, stamp INTEGER, rate REAL, PRIMARY KEY (algo, stamp))""")


def sync(db, rpc, tip, now):
    """Descendre jusqu'au premier ancêtre commun et remplacer la branche en une transaction."""
    saved = db.execute("SELECT max(height) FROM blocks").fetchone()[0]
    h, expected = tip["height"], tip["hash"]
    pending = []
    floor = now - 31 * DAY
    while h > 0:
        local = db.execute("SELECT hash FROM blocks WHERE height=?", (h,)).fetchone()
        if local == (expected,):
            break
        page = rpc("getblocks", h, min(h, 50))
        if not page:
            raise ValueError("Page vide")
        for b in page:
            if b["height"] != h or b["hash"] != expected or not HEX.fullmatch(expected):
                raise ValueError("Chaîne incohérente, prochaine tentative au prochain relevé")
            pool = b["pool_id"]
            if pool is not None and (not ID.fullmatch(pool) or pool == "private"):
                pool = None
            if (b["algorithm"] not in ALGOS or not HEX.fullmatch(b["work_hex"])
                    or int(b["work_hex"], 16) <= 0 or not HEX.fullmatch(b["previous"])):
                raise ValueError("Bloc incomplet")
            pending.append((h, expected, b["time"], b["algorithm"], b["work_hex"], pool))
            expected = b["previous"]
            h -= 1
        if b["time"] < floor:
            break
        if len(pending) >= 150000:
            raise ValueError("Limite de rattrapage atteinte")
    if rpc("getblockhash", tip["height"]) != tip["hash"]:
        raise ValueError("Pointe remplacée pendant le relevé")
    # Une page peut déborder sur la partie commune. Mesurer la divergence exacte.
    fork = next((i for i, block in enumerate(pending)
                 if db.execute("SELECT hash FROM blocks WHERE height=?", (block[0],)).fetchone()
                 == (block[1],)), len(pending))
    common = tip["height"] - fork
    depth = max(0, (saved or 0) - common)
    if depth and tip["height"] < saved and fork == 0:
        raise ValueError("Nœud en retard sur le cache")
    db.execute("DELETE FROM blocks WHERE height>?", (common,))
    db.executemany("INSERT INTO blocks VALUES(?,?,?,?,?,?,NULL)", pending[:fork])
    db.execute("DELETE FROM blocks WHERE stamp<?", (floor,))
    return depth


def table(rows, now, days, algo, alerts):
    groups = collections.defaultdict(lambda: [0, 0, 0])
    for stamp, kind, work, pool, domain in rows:
        if stamp < now - days * DAY or kind != algo:
            continue
        group = groups[pool or UNKNOWN]
        group[0] += 1
        group[1] += int(work, 16)
        group[2] += bool(domain)
    total = sum(v[1] for v in groups.values())
    count = sum(v[0] for v in groups.values())
    result = []
    for name, (blocks, work, backed) in sorted(groups.items(), key=lambda x: -x[1][1]):
        share = 100 * work / total
        level = ""
        if name != UNKNOWN and count >= 30:
            level = "critique" if share >= 50 else "danger" if share >= 40 else "vigilance" if share >= 30 else ""
            if level:
                alerts.append(f"{level.upper()} · {algo} · {days} j · {name} {share:.1f} % du travail estimé")
        if name == UNKNOWN and share >= 30:
            alerts.append(f"ATTRIBUTION INCOMPLÈTE · {algo} · {days} j · {share:.1f} % sans identité")
        result.append(dict(name=name, blocks=blocks, share=round(share, 2), backed=backed, level=level))
    # Un identifiant par bloc ne doit pas produire un tableau de plusieurs milliers de lignes.
    if len(result) > 50:
        keep = result[:50]
        rest = result[50:]
        unknown = [row for row in rest if row["name"] == UNKNOWN]
        keep.extend(unknown)
        others = [row for row in rest if row["name"] != UNKNOWN]
        if others:
            work = sum(groups[row["name"]][1] for row in others)
            keep.append(dict(name=f"Autres ({len(others)})", share=round(100 * work / total, 2),
                             blocks=sum(r["blocks"] for r in others),
                             backed=sum(r["backed"] for r in others), level=""))
        result = keep
    return dict(days=days, algo=algo, count=count, groups=result)


def observe(db, rpc, peers, domains, now):
    tip = rpc("getnetworkstats")
    if tip["chain"] != "main" or not tip["height"]:
        raise ValueError("Nœud principal BXL attendu")
    alerts = []
    if rpc("getblockchaininfo")["initialblockdownload"]:
        raise ValueError("Synchronisation du nœud en cours")
    previous_final = db.execute("SELECT height,hash FROM checkpoint").fetchone()
    if previous_final:
        h, old_hash = previous_final
        if tip["height"] < h or rpc("getblockhash", h) != old_hash:
            raise FinalityConflict("Désaccord sur un bloc déjà finalisé")
    depth = sync(db, rpc, tip, now)
    final = tip.get("final_height")
    if final and (not previous_final or final > previous_final[0]):
        final_hash = rpc("getblockhash", final)
        if rpc("getblockhash", tip["height"]) != tip["hash"]:
            raise ValueError("Changement de chaîne pendant la vérification")
        db.execute("DELETE FROM checkpoint")
        db.execute("INSERT INTO checkpoint VALUES(?,?)", (final, final_hash))
    elif previous_final and (not final or final < previous_final[0]):
        alerts.append("FINALITÉ · recul de la hauteur finalisée")
    if depth:
        alerts.append(f"RÉORGANISATION · {depth} bloc(s) remplacé(s)")
    if tip.get("undone"):
        alerts.append("RÉORGANISATION · retour signalé par le nœud dans les dernières 24 h")
    if now - tip["time"] > max(900, 10 * tip["block_time"]):
        alerts.append("RETARD · dernier bloc ancien")
    if tip["time"] > now + 300:
        alerts.append("HORLOGE · bloc daté dans le futur")
    if not tip.get("final_height"):
        alerts.append("FINALITÉ · aucun bloc finalisé")
    if rpc("getconnectioncount") < 2:
        alerts.append("CONNECTIVITÉ · moins de deux pairs connectés")
    if not peers:
        alerts.append("CONTRÔLE PARTIEL · aucun nœud indépendant configuré")
    checked = 0
    for i, peer in enumerate(peers, 1):
        try:
            other = peer("getnetworkstats")
            if other["chain"] != "main":
                raise ValueError("Réseau incorrect")
            if peer("getblockchaininfo")["initialblockdownload"]:
                alerts.append(f"SYNCHRONISATION · témoin {i} en cours de rattrapage")
                continue
            height = min(tip["height"], other["height"])
            if abs(tip["height"] - other["height"]) > 6:
                alerts.append(f"RETARD · témoin {i} décalé de plus de 6 blocs")
            if peer("getblockhash", height) != rpc("getblockhash", height):
                alerts.append(f"DIVERGENCE · témoin {i} à la hauteur {height}")
            else:
                checked += 1
        except ERRORS:
            alerts.append(f"INDISPONIBLE · témoin {i}")
    for pool, domain in domains.items():
        try:
            hashes = attest(domain, pool)
            db.executemany("UPDATE blocks SET domain=? WHERE pool=? AND hash=?",
                           [(domain, pool, h) for h in hashes])
        except ERRORS:
            alerts.append(f"ATTESTATION INDISPONIBLE · {pool}")
    db.execute("DELETE FROM rates WHERE stamp<?", (now - 3600,))
    for algo, rate in zip(ALGOS, (tip["hashrate"], tip.get("randomx", {}).get("hashrate"))):
        if rate is None:
            continue
        previous = db.execute(
            "SELECT avg(rate),count(*) FROM rates WHERE algo=? AND stamp BETWEEN ? AND ?",
            (algo, now - 3600, now - 600)).fetchone()
        if previous[1] >= 10 and previous[0] and rate > 2 * previous[0]:
            alerts.append(f"PUISSANCE · estimation {algo} supérieure au double de la référence")
        db.execute("INSERT OR REPLACE INTO rates VALUES(?,?,?)", (algo, now, rate))
    rows = db.execute("SELECT stamp,algo,work,pool,domain FROM blocks").fetchall()
    tables = [table(rows, now, d, a, alerts) for d in (1, 7, 30) for a in ALGOS]
    return dict(stamp=now, height=tip["height"], final=tip.get("final_height"), checked=checked,
                witnesses=len(peers), start=min(row[0] for row in rows), tables=tables, alerts=alerts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=39736)
    parser.add_argument("--witness", type=int, action="append", default=[])
    parser.add_argument("--domains", type=Path)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--manifest", help="Publier les blocs locaux sous cet identifiant")
    args = parser.parse_args()
    if len(set([args.port, *args.witness])) != 1 + len(args.witness):
        parser.error("Ports distincts requis")
    if args.manifest and (not ID.fullmatch(args.manifest) or args.manifest == "private"):
        parser.error("Identifiant de pool invalide")
    os.umask(0o077)
    args.state.mkdir(parents=True, exist_ok=True)
    rpc = node(args.port)
    peers = [node(p) for p in args.witness]
    now = int(time.time())
    output = args.state / "status.json"
    try:
        domains = json.loads(args.domains.read_text()) if args.domains else {}
        if (not isinstance(domains, dict) or len(domains) > 20
                or any(not ID.fullmatch(key) or not isinstance(val, str) for key, val in domains.items())):
            raise ValueError("Registre invalide")
        with sqlite3.connect(args.state / "watch.sqlite") as db:
            init(db)
            report = observe(db, rpc, peers, domains, now)
        publish(output, report)
        if args.manifest:
            stats = rpc("getpoolstats")
            hashes = [b["hash"] for group in (stats, stats.get("randomx", {}))
                      for b in group.get("blocks", []) if HEX.fullmatch(b["hash"])]
            publish(args.state / "bxl-pool.json", dict(id=args.manifest, blocks=hashes))
        for alert in report["alerts"]:
            print(alert, file=sys.stderr)
    except FinalityConflict as error:
        print("CRITIQUE", error, file=sys.stderr)
        publish(output, dict(stamp=now, alerts=["CRITIQUE · désaccord sur un bloc finalisé"], tables=[]))
        return 2
    except ERRORS as error:
        print("Échec du relevé", error, file=sys.stderr)
        publish(output, dict(stamp=now, alerts=["DONNÉES INDISPONIBLES · vérifier le journal local"], tables=[]))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
