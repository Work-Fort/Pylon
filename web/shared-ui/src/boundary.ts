// SPDX-License-Identifier: Apache-2.0
/**
 * What a host and the shared UI know of each other: a DOM element, plain data
 * and callbacks. No component, signal or Proto message crosses it, so each side
 * can have its own Solid. This is version 1 of the shell interface.
 */

interface AccessCommonProps {
  /** Name of the fort, as in its addresses: `/forts/{fort}/api/...`. */
  fort: string;
  /** Name of the service that keeps the bundles and the team directory. Default: `hive`. */
  directoryService?: string;
  /**
   * Called when unsaved changes or a running save begin (`true`) and when there
   * are none any more (`false`), also by unmounting. Meanwhile the element also
   * contains `data-wf-busy="true"`. Don't reload the page while it is busy.
   */
  onBusyChange?: (busy: boolean) => void;
}

/** Who may do what in one service. */
export interface ServiceAccessProps extends AccessCommonProps {
  view?: 'service';
  /** Name of the service, as in the fort's list of services. */
  service: string;
  /** Opens a bundle. Without it, bundles have no link. */
  onOpenBundle?: (name: string) => void;
}

/** The bundles: who has them, and what they allow in every service. */
export interface BundlesProps extends AccessCommonProps {
  view: 'bundles';
  /** Name of the bundle to show first. */
  bundle?: string;
}

export type AccessProps = ServiceAccessProps | BundlesProps;

/** The module `./access`. */
export interface AccessModule {
  /** Shows the editor in `el`, in place of what was mounted there. */
  mount(el: HTMLElement, props: AccessProps): void;
  /** Removes it, and stops what it was still loading. Does nothing when nothing is mounted. */
  unmount(el: HTMLElement): void;
}
