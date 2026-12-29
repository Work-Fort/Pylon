# @workfort/shared-ui

The WorkFort UI that several hosts show: at first the access editor, which says who can do what in each service of a
fort and lets people change it. It has one source and two builds.

| Build | For | Solid | Voidable, its theme and Lit |
|---|---|---|---|
| `dist/remote`, inside Pylon's binary | Connected Forts: Scope loads it from the fort's Pylon | in the file | Scope's |
| `dist/lib`, the npm package | Embedded Forts: Scope compiles it in | the host's | the host's |

## Use

Load `@voidable/theme` in the page, then:

```ts
import { mount, unmount } from '@workfort/shared-ui/access';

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

## Work on it

From the repository root, with the tools from `mise.toml`:

```sh
mise run build:shared-ui   # the bundle in Pylon; `mise run build:dev` does this too
mise run test-shared-ui    # types, unit tests, and both builds against the same tests
```

The versions of `@voidable/ui` and `@voidable/theme` in `devDependencies` are exact. They go into the bundle's manifest,
and Scope refuses a bundle that was built with a newer Voidable than it has. So raise them only after Scope.

The tests use a made-up fort (`test/fixture.ts`) and never call a real one.
