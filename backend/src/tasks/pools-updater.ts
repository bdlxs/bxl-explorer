import { createHash } from 'crypto';
import { readFile } from 'fs/promises';
import poolsParser from '../api/pools-parser';
import config from '../config';
import DB from '../database';
import logger from '../logger';

class PoolsUpdater {
  currentSha: string | null = null;

  public async updatePoolsJson(): Promise<void> {
    if (!config.MEMPOOL.ENABLED) {
      return;
    }

    const path = config.MEMPOOL.POOLS_JSON_PATH;
    if (!path) {
      await poolsParser.$insertUnknownPool();
      return;
    }

    const file = await readFile(path, 'utf8');
    const pools = JSON.parse(file);
    if (!Array.isArray(pools)) {
      throw new Error(`Expected an array of mining pools in ${path}`);
    }

    poolsParser.setMiningPools(pools);
    const sha = createHash('sha1').update(file).digest('hex');
    this.currentSha = sha;
    if (!config.DATABASE.ENABLED || sha === await this.getShaFromDb()) {
      return;
    }

    // Migrate pool records and reclassify blocks before recording the new revision.
    try {
      await poolsParser.migratePoolsJson();
      await DB.query(`INSERT INTO state (name, number, string) VALUES ('pools_json_sha', NULL, ?)
        ON DUPLICATE KEY UPDATE string = VALUES(string)`, [sha]);
    } catch (error) {
      this.currentSha = null;
      throw error;
    }
  }

  public async getShaFromDb(): Promise<string | null> {
    try {
      const [rows]: any[] = await DB.query('SELECT string FROM state WHERE name="pools_json_sha"');
      return (rows.length > 0 ? rows[0].string : null);
    } catch (e) {
      logger.err('Cannot fetch pools-v2.json sha from db. Reason: ' + (e instanceof Error ? e.message : e), logger.tags.mining);
      return null;
    }
  }

}

export default new PoolsUpdater();
