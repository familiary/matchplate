# matchplate container

How to build and run it: [`docs/DOCKER.md`](../docs/DOCKER.md).

| file | what it is |
|---|---|
| `build.sh` | builds `matchplate:<rev>` and `matchplate:latest` from `git archive HEAD` |
| `Dockerfile` | the image: Python with pinned SMDA/MCRIT, C toolchains, the msvc link chain, rustup |
| `compose.standalone.yml` | matchplate plus its own MCRIT (recommended) |
| `compose.yml` | matchplate attached to an MCRIT started with `deploy/mcrit.sh` |
| `entrypoint.sh` | seeds the msvc support files into the `build` volume and checks that mounts are writable |
| `requirements.txt` | the pinned Python packages |
