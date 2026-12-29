// SPDX-License-Identifier: Apache-2.0
/** `@workfort/shared-ui/access`: the same surface as the bundle in Pylon, for hosts that compile it in. */
// Defines the elements that the editor uses. The host loads @voidable/theme.
import '@voidable/ui';

export { mount, unmount } from '../access/mount';
export type { AccessModule, AccessProps, BundlesProps, ServiceAccessProps } from '../boundary';
