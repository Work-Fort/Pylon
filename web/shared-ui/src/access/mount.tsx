// SPDX-License-Identifier: Apache-2.0
/** The access surface as a module: `mount` and `unmount`, see `boundary.ts`. */
import { createEffect, createSignal, onCleanup, Show, type Component } from 'solid-js';
import { render } from '@solidjs/web';
import type { AccessProps, BundlesProps, ServiceAccessProps } from '../boundary';
import { fetchPolicyServices, serviceRoot, type PolicyService } from '../lib/services';
import css from './access.css?inline';
import { Bundles } from './bundles';
import { BusyContext, createBusy } from './busy';
import { PermissionEditor } from './editor';
import { Banner } from './parts';
import { errorText } from './state';

const Access: Component<{ mount: AccessProps }> = (props) => {
  const given = props.mount;
  const [services, setServices] = createSignal<PolicyService[] | null>(null);
  const [error, setError] = createSignal('');
  const busy = createBusy();
  const abort = new AbortController();
  onCleanup(() => abort.abort());
  fetchPolicyServices(given.fort, abort.signal).then(
    (list) => { if (!abort.signal.aborted) setServices(list); },
    (e) => { if (!abort.signal.aborted) setError(errorText(e)); },
  );

  let told = false;
  const tell = (now: boolean) => { if (now !== told) { told = now; given.onBusyChange?.(now); } };
  createEffect(busy.busy, tell);
  onCleanup(() => tell(false));

  const hive = `${serviceRoot(given.fort, given.directoryService ?? 'hive')}/v1`;
  return (
    <BusyContext value={busy}>
      <div class="access" data-wf-busy={busy.busy() ? 'true' : undefined}>
        <Show when={error()}><Banner color="error">{error()}</Banner></Show>
        <Show when={services()}>
          {(list) => (given.view === 'bundles'
            ? <Bundles hive={hive} services={list()} initial={(given as BundlesProps).bundle} />
            : <OneService hive={hive} services={list()} mount={given as ServiceAccessProps} />)}
        </Show>
      </div>
    </BusyContext>
  );
};

const OneService: Component<{ hive: string; services: PolicyService[]; mount: ServiceAccessProps }> = (props) => (
  <Show
    when={props.services.find((s) => s.name === props.mount.service)}
    fallback={<Banner color="error">This service doesn’t share its permissions with WorkFort.</Banner>}
  >
    {(s) => <PermissionEditor hive={props.hive} base={s().base} label={s().label} onOpenBundle={props.mount.onOpenBundle} />}
  </Show>
);

let styled = false;
/** The styles come with the code, so that both builds are one file. Adopted sheets also work under a strict `style-src`. */
function addStyles(): void {
  if (styled) return;
  styled = true;
  if ('adoptedStyleSheets' in document && 'replaceSync' in CSSStyleSheet.prototype) {
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(css);
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
  } else {
    document.head.append(Object.assign(document.createElement('style'), { textContent: css }));
  }
}

const mounted = new WeakMap<HTMLElement, () => void>();

export function mount(el: HTMLElement, props: AccessProps): void {
  unmount(el);
  addStyles();
  // A copy: later changes to the host's object mean nothing.
  const given = { ...props };
  mounted.set(el, render(() => <Access mount={given} />, el));
}

export function unmount(el: HTMLElement): void {
  const dispose = mounted.get(el);
  mounted.delete(el);
  dispose?.();
}
