# TypeScript scripts

Keep `just` recipes short and put complex logic in `scripts/ts`.
CI and developers run the same recipes.

Keep shell scripts inside Nix builds and VM guests to avoid adding Node to those environments.
Recipes such as `just shell` and `just setup-roots` also need to work before the dev shell provides Node.
So a TypeScript recipe depends on `_ts`, which links the dev shell's Node at `results/node` and the npm packages (see below).
It runs `{{ _node }}` rather than `node`.

## Running

The dev shell's Node runs `.ts` files directly by stripping types.
Import local modules with their extension (`./lib/run.ts`).

Node skips type checking, so `just lint-ts` runs `tsc`.
The `erasableSyntaxOnly` setting rejects syntax that requires JavaScript generation, such as enums and parameter properties.

## Style

Define functions as arrow functions bound to `const`, such as `const total = (rows: Row[]) => ...`.
Use a `function` declaration only where an arrow function cannot express the definition:

- a function called before its definition while the module loads;
- overload signatures;
- an assertion function (`asserts value is T`), which as a `const` needs an explicit type annotation;
- a generator (`function*`).

## Reading other tools' output

Describe JSON from other tools, such as duvet or nextest, with a [zod](https://zod.dev) schema and read it with `readJson` or `parseJson` from `lib/json.ts`.
Take the type from the schema with `z.infer` instead of writing it separately.
A change in the tool's output then fails with the path to the field that changed instead of producing a wrong report.

Describe only the fields the script reads; zod drops the others.
Put a schema in `lib/` when more than one script reads the same data.

## Tests

Put tests beside the module in `name.test.ts` using `node:test` and `node:assert`.
`just lint-ts` also runs `node --test` and `prettier --check`.

## npm packages

Nix fetches the packages pinned in `scripts/ts/package-lock.json` and verifies their hashes.
`just node-modules` links the result into `scripts/ts/node_modules` as a Nix garbage collection root.
Every TypeScript recipe creates this link through its `_ts` dependency.
That rebuilds it only when `package.json`, the lockfile, `.npmrc` or the Nix pins have changed.

To add or update a package, edit `scripts/ts/package.json` and run `just npm-lock` in the dev shell.
This refreshes the lockfile and links the updated packages.
Commit both JSON files together.

Keep the major version of `@types/node` in sync with the dev shell's `nodejs`.
