import { BlockExtended, IDifficultyAdjustment } from '../mempool.interfaces';
import blocks from './blocks';

const BLOCK_TARGET_MS = 60_000;

export function averageBlockTime(first: { height: number; timestamp: number }, last: { height: number; timestamp: number }): number {
  const count = last.height - first.height;
  const seconds = last.timestamp - first.timestamp;
  return count > 0 && seconds > 0 ? Math.round(seconds * 1000 / count) : BLOCK_TARGET_MS;
}

class DifficultyAdjustmentApi {
  public getDifficultyAdjustment(pendingBlock?: BlockExtended): IDifficultyAdjustment | null {
    const cached = blocks.getBlocks();
    const latest = pendingBlock ?? cached[cached.length - 1];
    if (!latest) {
      return null;
    }
    const first = cached.find(block => block.height >= latest.height - 24 && block.height <= latest.height) ?? latest;
    const timeAvg = averageBlockTime(first, latest);

    // Keep the upstream websocket shape for consumers of block timing.
    // Epoch fields have no equivalent on BXL.
    return {
      progressPercent: 0,
      difficultyChange: 0,
      estimatedRetargetDate: 0,
      remainingBlocks: 0,
      remainingTime: 0,
      previousRetarget: 0,
      previousTime: first.timestamp,
      nextRetargetHeight: 0,
      timeAvg,
      adjustedTimeAvg: timeAvg,
      timeOffset: 0,
      expectedBlocks: 0,
    };
  }
}

export default new DifficultyAdjustmentApi();
