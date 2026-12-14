# Deploying

The Docker image serves the API and the dashboard on one port, so any host that runs a
Dockerfile works. You need an account with the host; nothing here creates one.

## Render (or Railway, Fly.io, Koyeb)

1. Push this repository to GitHub.
2. Create a new web service from the repository and choose the Dockerfile runtime.
3. Set the port to 8000 and add environment variables:
   - `OSV_MODE=api`
   - `GITHUB_TOKEN=<a fine-grained token with read access to public repositories>` (optional, but
     without it the service shares GitHub's 60-requests-an-hour limit)
4. Add a persistent disk mounted at `/data` if you want scan history to survive restarts.
5. Health check path: `/api/health`.

## Local mirror instead of api.osv.dev

```bash
docker compose run --rm reporadar python -m reporadar.osv_mirror   # downloads and indexes OSV's export, about 1 GB on disk
OSV_MODE=mirror docker compose up
```

The mirror is written to the `radar-data` volume. Run the first command again (daily is
sensible) to pick up new advisories.
