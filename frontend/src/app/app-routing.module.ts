import { NgModule } from '@angular/core';
import { Routes, RouterModule } from '@angular/router';
import { AppPreloadingStrategy } from '@app/app.preloading-strategy';
import { BlockViewComponent } from '@components/block-view/block-view.component';
import { EightBlocksComponent } from '@components/eight-blocks/eight-blocks.component';
import { MempoolBlockViewComponent } from '@components/mempool-block-view/mempool-block-view.component';
import { ClockComponent } from '@components/clock/clock.component';
import { StatusViewComponent } from '@components/status-view/status-view.component';

const disabledPaths = new Set([
  'about', 'docs', 'api', 'monitoring', 'acceleration', 'accelerator', 'accelerate', 'accelerate-checkout',
  'services', 'login', 'account', 'enterprise', 'treasuries', 'lightning', 'liquid',
  'faucet', 'wallet', 'wallets', 'widget', 'custom-dashboard', 'dashboard', 'tracker',
  'terms-of-service', 'privacy-policy', 'trademark-policy', 'tools/calculator', 'stratum',
  'testnet', 'testnet4', 'signet', 'regtest', 'sp', 'nodes',
  'graphs/price', 'graphs/lightning', 'graphs/acceleration', 'graphs/mining/block-health',
  'preview/wallet', 'preview/lightning', 'preview/liquid', 'preview/testnet', 'preview/testnet4',
  'preview/signet', 'preview/regtest',
]);

const routes: Routes = [
  {
    matcher: segments => {
      const first = segments[0]?.path;
      const second = segments[1]?.path;
      return disabledPaths.has(first) || disabledPaths.has(`${first}/${second}`) ||
        disabledPaths.has(`${first}/${second}/${segments[2]?.path}`) ? { consumed: segments } : null;
    },
    redirectTo: '/',
  },
  {
    path: '',
    pathMatch: 'full',
    loadChildren: () => import('@app/bitcoin-graphs.module').then(m => m.BitcoinGraphsModule),
    data: { preload: true },
  },
  {
    path: '',
    loadChildren: () => import('@app/master-page.module').then(m => m.MasterPageModule),
    data: { preload: true },
  },
  {
    path: 'preview',
    children: [
      {
        path: '',
        loadChildren: () => import('@app/previews.module').then(m => m.PreviewsModule)
      },
    ],
  },
  {
    path: 'clock',
    redirectTo: 'clock/mempool/0'
  },
  {
    path: 'clock/:mode',
    redirectTo: 'clock/:mode/0'
  },
  {
    path: 'clock/:mode/:index',
    component: ClockComponent,
  },
  {
    path: 'view/block/:id',
    component: BlockViewComponent,
  },
  {
    path: 'view/mempool-block/:index',
    component: MempoolBlockViewComponent,
  },
  {
    path: 'view/blocks',
    component: EightBlocksComponent,
  },
  {
    path: 'status',
    data: { networks: ['bitcoin', 'liquid'] },
    component: StatusViewComponent
  },
  {
    path: '',
    loadChildren: () => import('@app/bitcoin-graphs.module').then(m => m.BitcoinGraphsModule),
    data: { preload: true },
  },
  { path: '**', redirectTo: '' },
];

@NgModule({
  imports: [RouterModule.forRoot(routes, {
    initialNavigation: 'enabledBlocking',
    scrollPositionRestoration: 'enabled',
    anchorScrolling: 'disabled',
    preloadingStrategy: AppPreloadingStrategy
  })],
})
export class AppRoutingModule { }
