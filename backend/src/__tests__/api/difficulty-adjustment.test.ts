import { averageBlockTime } from '../../api/difficulty-adjustment';

jest.mock('../../api/blocks', () => ({}));

describe('BXL block timing', () => {
  it('uses the timestamps and heights of the sampled blocks', () => {
    expect(averageBlockTime({ height: 10099, timestamp: 100 }, { height: 10102, timestamp: 250 })).toBe(50_000);
  });

  it('falls back to the one-minute target when there is no usable interval', () => {
    expect(averageBlockTime({ height: 0, timestamp: 100 }, { height: 0, timestamp: 100 })).toBe(60_000);
    expect(averageBlockTime({ height: 1, timestamp: 100 }, { height: 2, timestamp: 90 })).toBe(60_000);
  });
});
