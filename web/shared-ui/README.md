# @workfort/ui

The WorkFort UI that several hosts show:

- **`./access`**: the access editor, which says who can do what in each service of a fort and lets people change it.
- **`./profile`**: mentions, profile cards and the words for presence.
- **`./time`**: times in the host's time zone and hour format.

The access editor has one source and two builds. The other two are only in the npm package.

| Build | For | Solid | Voidable, its theme and Lit |
|---|---|---|---|
| `dist/remote`, inside Pylon's binary | Connected Forts: Scope loads it from the fort's Pylon | in the file | Scope's |
| `dist/lib`, the npm package | Embedded Forts: Scope compiles it in | the host's | the host's |

## Use

Load `@voidable/theme` in the page, then:

```ts
import { mount, unmount } from '@workfort/ui/access';

mount(el, { fort: 'home', service: 'archive', onBusyChange: (busy) => { /* don't reload while true */ } });
mount(el, { fort: 'home', view: 'bundles', bundle: 'reader' });
unmount(el);
```

`src/boundary.ts` is the whole interface: a DOM element, plain data and callbacks. No component or signal crosses it.
Mounting again replaces what is there; unmounting stops what was still loading. While there are unsaved changes or a
save is running, `onBusyChange` has said `true` and the element contains `data-wf-busy="true"`.

The entry in Pylon is a Module Federation container with the module `./access`, which has the same two functions. It
takes `@voidable/ui` from the share scope. It is a single file, so an open page never misses a chunk when Pylon is
upgraded or rolled back.

### Mentions and profile cards

```ts
import { formatPresence, mountMention, mountProfileCard, unmountMention, unmountProfileCard } from '@workfort/ui/profile';

const profile = {
  type: 'agent', username: 'archive-dev', heldHandle: 'archive',
  presence: { online: true, state: 'working' }, workItem: 'wi_12', lastSeen: '2026-12-14T15:30:00Z',
};
mountMention(span, { name: 'archive', isSelf: false, profile }); // Opens the card.
mountProfileCard(div, { kind: 'group', handle: 'night-crew', memberCount: 6 });
formatPresence({ type: 'agent', online: true, state: 'idle' }); // { label: 'Idle', tone: 'away', dotColor: 'yellow' }
```

It is plain DOM and needs no Solid. Pass on Chat's own `online` and `state`: only `formatPresence` turns them into words.
When presence isn't known, such as when Chat can't be reached, pass `null`, and there is no state line. Mount again to
change what is shown; an open card stays open. `kind` is `unheld` for a role nobody holds, and `unknown` when there is
nothing to say about a name. `statusEmoji` and `statusText` are the status somebody set themselves.
For an emoji that is a picture, set `statusEmojiUrl`, and `statusEmojiStillUrl` for people who want less motion; `statusEmoji`
is then shown when the picture doesn't load. Set `hideLastSeen` for
somebody who chose "Show me as offline". For an avatar of your own, set `color="auto"` and `color-key` to
`avatarColorKey(username)`, so that somebody has one colour everywhere, also under a new display name. `src/profile/card.ts` has every field.

### Times

```ts
import { formatFullTimestamp, formatLocalizedTimestamp, subscribeTimeSettings } from '@workfort/ui/time';

const show = () => { time.textContent = formatLocalizedTimestamp(at); time.title = formatFullTimestamp(at); };
show();
const stop = subscribeTimeSettings(show);
```

The time zone rules of a web view can be older than the system's. Scope then publishes the right ones on `window`, and
these functions use them. `formatHostDate(at, options)` takes the options of `Intl.DateTimeFormat` for any other form. Don't format with `Intl` or `toLocaleString` directly. Text without a time zone gives an empty
string. `getEffectiveTimeZone()` is only right for now; for another moment use `resolveOffsetMinutes()`.

Days and input are in the host's zone too. Don't use the fields of a `Date` for them:

```ts
import { hostDateParts, hostDayKey, hostLocalToUtc, isSameHostDay, parseHostLocalDateTime } from '@workfort/ui/time';

isSameHostDay(due, Date.now()); // Today?
hostDayKey(due); // '2026-12-14', to group by.
const { year, month, day, weekday } = hostDateParts(due)!; // Months from 1; 0 is Sunday.
hostLocalToUtc(year, month, day, 23, 59); // The end of that day, as a Date.
parseHostLocalDateTime('2026-12-14T23:59'); // From an <input type="datetime-local">.
```

This is for moments. A date without a time, or a schedule with a zone of its own, keeps its meaning: don't pass it through here.

## Work on it

From the repository root, with the tools from `mise.toml`:

```sh
mise run build:shared-ui   # the bundle in Pylon; `mise run build:dev` does this too
mise run test-shared-ui    # types, unit tests, and both builds against the same tests
```

The versions of `@voidable/ui` and `@voidable/theme` in `devDependencies` are exact. They go into the bundle's manifest,
and Scope refuses a bundle that was built with a newer Voidable than it has. So raise them only after Scope.

The tests use a made-up fort (`test/fixture.ts`) and never call a real one.
