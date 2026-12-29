# deploy

- `docker/`: the Dockerfiles. `Dockerfile.control` (with `ztg-ctl`) and `Dockerfile.runtime` are built from the repository root, `Dockerfile.web` from `apps/web`
- `oss/docker-compose.yml`: ZTG on one computer, with Postgres and Redis. The [quick start](../README.md#quick-start) uses it
- `oss/setup.sh`: builds the images and writes `oss/.env`. It keeps every value that is already there
- `AWS.md`: how to keep the keys of connectors in AWS Secrets Manager
- `oss/docker-compose.dev.yml`: only Postgres and Redis, for running ZTG [from source](../CONTRIBUTING.md#run-it-from-source)

## How the containers are kept apart

- Only the console (3000) and the gateway for agents (8443) have a port, and only on this computer.
- `ztg-runtime`, which agents talk to, gets neither the master key nor a network that Postgres is on. The console reaches only `ztg-control`.
- ZTG's own containers run without root, without capabilities and with a read-only file system.
- A connector can read its key from [AWS Secrets Manager](AWS.md), or, to try ZTG out, from `.env`. For each key in `.env` besides `ZTG_SECRET_STRIPE`, add its name under `x-keys` in the compose file.

## Not covered yet

- **Other computers.** The console and the gateway speak plain HTTP, which would show tokens and passwords to anyone on the way. They need a TLS proxy in front, and the compose file always announces `http://localhost` addresses.
- **Several runtimes.** The compose file starts one, on a fixed port.
