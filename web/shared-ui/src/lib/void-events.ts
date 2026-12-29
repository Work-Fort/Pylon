import { onCleanup } from 'solid-js';
import type { VoidElementEvents, VoidElementTagNameMap } from '@voidable/ui/types/elements';

type VoidTag = keyof VoidElementEvents & keyof VoidElementTagNameMap;
type VoidEventName<T extends VoidTag> = keyof VoidElementEvents[T] & string;

/**
 * Ref factory that binds a Voidable custom event (Solid 2 dropped `on:`).
 *
 *     <void-button ref={voidOn('void-button', 'void-click', () => save())} />
 *
 * Call it while the component renders (in JSX): the listener is removed with
 * the owning scope. Compose several with an array: `ref={[a, b]}`.
 */
export function voidOn<T extends VoidTag, E extends VoidEventName<T>>(
  _tag: T,
  type: E,
  handler: (event: VoidElementEvents[T][E]) => void,
): (el: VoidElementTagNameMap[T]) => void {
  let target: HTMLElement | undefined;
  const listener = (event: Event) => handler(event as VoidElementEvents[T][E]);
  onCleanup(() => target?.removeEventListener(type, listener));
  return (el) => {
    target = el;
    el.addEventListener(type, listener);
  };
}
