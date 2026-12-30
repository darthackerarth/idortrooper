# Local authorization lab

`contract.json` declares an allowed read and an explicitly denied read of a
synthetic flight plan. `observations.json` contains the corresponding test
outcomes. From the project root run:

```sh
idortrooper run --contract examples/contract.json --observations examples/observations.json
idortrooper demo --format json
```

The demo runs a separate three-case policy in process. The fixture covers an
owner, a collaborator and a guest. All accounts and responses are synthetic.
