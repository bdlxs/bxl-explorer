import { ChangeDetectionStrategy, Component } from '@angular/core';
import { SOURCE_URL } from '@app/bxl';

@Component({
  selector: 'app-global-footer',
  templateUrl: './global-footer.component.html',
  styleUrls: ['./global-footer.component.scss'],
  standalone: false,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class GlobalFooterComponent {
  readonly sourceUrl = SOURCE_URL;
}
