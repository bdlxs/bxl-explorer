import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { combineLatest, map } from 'rxjs';
import { StateService } from '@app/services/state.service';
import { blockSubsidy, HALVING_INTERVAL, SATS_PER_BXL } from '@app/bxl';

@Component({
  selector: 'app-difficulty',
  templateUrl: './difficulty.component.html',
  styles: [`
    .card { background-color: var(--bg); }
    .card-title { color: var(--title-fg); font-size: 1rem; text-align: center; }
    dl { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .45rem .75rem; }
    dt { font-weight: 500; }
    dd { margin: 0; text-align: end; white-space: nowrap; font-variant-numeric: tabular-nums; }
  `],
  standalone: false,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DifficultyComponent {
  private stateService = inject(StateService);

  stats$ = combineLatest([this.stateService.blocks$, this.stateService.difficultyAdjustment$]).pipe(
    map(([blocks, timing]) => {
      const height = Math.max(...blocks.map(block => block.height));
      const halvingHeight = (Math.floor(height / HALVING_INTERVAL) + 1) * HALVING_INTERVAL;
      const seconds = Math.round(timing.timeAvg / 1000);
      return {
        minutes: Math.floor(seconds / 60),
        seconds: seconds % 60,
        blocksUntilHalving: halvingHeight - height,
        reward: blockSubsidy(height) / SATS_PER_BXL,
        halvingReward: blockSubsidy(halvingHeight) / SATS_PER_BXL,
      };
    }),
  );
}
