# deploy

- `docker/`: the Dockerfiles (`Dockerfile.control` with `ztg-ctl`, `Dockerfile.runtime`, and `Dockerfile.web`), all built from the repository root
- `oss/docker-compose.yml`: ZTG on one computer, with Postgres and Redis. The [quick start](../README.md#quick-start) uses it
- `oss/setup.sh`: builds the images and writes `oss/.env`. It keeps every value that is already there
- `AWS.md`: how to keep the keys of connectors in AWS Secrets Manager
- `oss/docker-compose.dev.yml`: only Postgres and Redis, for running ZTG [from source](../CONTRIBUTING.md#run-it-from-source)

## How the containers are kept apart

- Only the console (3200) and the gateway for agents (8443) have a port, and only on this computer.
- `ztg-runtime`, which agents talk to, gets neither the master key nor a network that Postgres is on. The console reaches only `ztg-control`.
- ZTG's own containers run without root, without capabilities and with a read-only file system.
- A connector can read its key from [AWS Secrets Manager](AWS.md), or, to try ZTG out, from `.env`. For each key in `.env` besides `ZTG_SECRET_STRIPE`, add its name under `x-keys` in the compose file.

## Database migrations

- SQL migrations are embedded in `ztg-control` (`internal/store/postgres/migrations/*.sql`) and run automatically on startup before HTTP traffic is served.
- `ztg-control` connects briefly using `ZTG_ADMIN_DATABASE_URL`, acquires Postgres advisory lock `0x7a7467` so multiple replicas migrate one at a time, applies pending `.sql` files in lexical order (one transaction per file), verifies SHA-256 checksums in `public.schema_migrations` (refusing edited historical migrations), ensures 12 months of audit partitions exist, and sets passwords for the restricted `ztg_app` and `ztg_outbox_relay` roles (`NOSUPERUSER NOBYPASSRLS`).
- Once migrations finish, the admin connection is closed. All steady-state traffic runs under `ztg_app` and `ztg_outbox_relay` with `FORCE ROW LEVEL SECURITY`, and `GET /healthz` starts returning `200`.

## Not covered yet

- **Other computers.** The console and the gateway speak plain HTTP, which would show tokens and passwords to anyone on the way. They need a TLS proxy in front, and the compose file always announces `http://localhost` addresses.
- **Several runtimes.** The compose file starts one, on a fixed port.
