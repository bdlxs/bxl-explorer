import { Injectable } from '@angular/core';
import { BehaviorSubject } from 'rxjs';
import { defaultMempoolFeeColors } from '@app/app.constants';

@Injectable({
  providedIn: 'root'
})
export class ThemeService {
  readonly theme: string = 'default';
  readonly themeState$ = new BehaviorSubject({ theme: this.theme, loading: false });
  readonly mempoolFeeColors = defaultMempoolFeeColors;
}
