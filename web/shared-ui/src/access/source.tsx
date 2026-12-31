// SPDX-License-Identifier: Apache-2.0
/**
 * The Advanced tab: the service's policy as its own HuJSON text. It has what the
 * other tabs can't show, such as limits on a rule, so it is only ever edited as
 * the service sent it, never written from the structured form.
 */
import { createSignal, Show, type Component } from 'solid-js';
import type { ValidationReport } from '@workfort/proto';
import { voidOn } from '../lib/void-events';
import { validatePolicy } from './api';
import { plainMessage, plural } from './model';
import { Banner, Button, Report } from './parts';
import { lineRange, toEditor } from './source-text';
import { errorText, type PolicyState } from './state';

export const SourceEditor: Component<{ base: string; label: string; state: PolicyState }> = (props) => {
  const loaded = () => props.state.loaded()!;
  const text = () => props.state.source()?.text ?? loaded().hujson;
  const readOnly = () => !!loaded().lock || props.state.count() > 0;
  /** What the service said, and about which text. An answer about an older text isn't shown. */
  const [checked, setChecked] = createSignal<{ text: string; report?: ValidationReport; error?: string } | null>(null);
  const [checking, setChecking] = createSignal(false);
  const answer = () => { const c = checked(); return c && c.text === text() ? c : null; };
  let box: HTMLElement | undefined;

  const check = () => {
    const asked = text();
    setChecking(true);
    validatePolicy(props.base, asked).then(
      (report) => { setChecked({ text: asked, report }); setChecking(false); },
      (e) => { setChecked({ text: asked, error: errorText(e) }); setChecking(false); },
    );
  };
  const goTo = (line: number) => {
    const area = box?.querySelector('textarea');
    if (!area) return;
    area.focus();
    area.setSelectionRange(...lineRange(area.value, line));
    area.scrollTop = Math.max(0, (line - 4) * (parseFloat(getComputedStyle(area).lineHeight) || 0));
    area.scrollLeft = 0;
  };
  const newer = () => {
    const r = loaded().revision;
    return `${r?.createdBy || 'Someone else'} saved ${r?.revision ? `version ${r.revision}` : 'a new version'}`;
  };
  return (
    <div class="stack source-editor">
      <p class="quiet">
        The whole policy of {props.label} as text, with its comments and every setting. JSON with comments and trailing commas (HuJSON).
      </p>
      <Show when={props.state.count() > 0}>
        <Banner color="warning">
          You have {plural(props.state.count(), 'unsaved change')} on the Access tab. Save or discard {props.state.count() === 1 ? 'it' : 'them'} before you edit here.
        </Banner>
      </Show>
      <Show when={props.state.stale()}>
        <Banner color="warning">
          <span class="strong">{newer()} while you were editing.</span> Your draft is kept below, but can’t be saved until you choose.
          If you keep it, the review shows everything it would change in the new version, including what they saved.
        </Banner>
        <void-actions>
          <Button onPress={props.state.discard}>Discard my draft</Button>
          <Button onPress={props.state.keepSource}>Keep my draft and compare</Button>
        </void-actions>
      </Show>
      <void-card>
        <void-card-body>
          <void-field label="Policy source">
            <void-textarea
              rows={24} readonly={readOnly()} spellcheck="false" autocorrect="off" autocapitalize="off" autocomplete="off"
              prop:value={toEditor(text())}
              ref={[(el: HTMLElement) => { box = el; }, voidOn('void-textarea', 'void-input', (e) => props.state.changeSource(e.detail.value))]}
            />
          </void-field>
        </void-card-body>
        <Show when={!readOnly()}>
          <void-card-footer><Button disabled={checking()} onPress={check}>{checking() ? 'Checking…' : 'Check for problems'}</Button></void-card-footer>
        </Show>
      </void-card>
      <Show when={!readOnly()}>
        <div class="stack" role="status">
          <Show when={answer()}>
            {(a) => (
              <>
                <Show when={a().error}><Banner color="error">{props.label} couldn’t check this. {plainMessage(a().error!)}</Banner></Show>
                <Show when={a().report?.valid}><Banner color="success">{props.label} accepts this text. Nothing is saved yet.</Banner></Show>
                <Report report={a().report} source onLine={goTo} />
              </>
            )}
          </Show>
        </div>
      </Show>
    </div>
  );
};
