// SPDX-License-Identifier: Apache-2.0
/** A host's own code, for the type check of the packed declarations. */
import { mount, unmount, type AccessModule, type AccessProps } from '@workfort/shared-ui/access';

const props: AccessProps[] = [
  { fort: 'home', service: 'archive', onBusyChange: (busy: boolean) => void busy, onOpenBundle: (name: string) => void name },
  { fort: 'home', view: 'bundles', bundle: 'reader' },
  // @ts-expect-error A service's access needs its name.
  { fort: 'home' },
];
export const access: AccessModule = { mount, unmount };
export function show(el: HTMLElement): void { mount(el, props[0]!); unmount(el); }
