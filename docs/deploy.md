# Deploying Patch Watch

Patch Watch is one Docker container. It needs a small always-on machine and
a persistent disk (about 1 GB) for its database, businesses and briefs.
Mount the disk at `/app/var`. On first start the container copies the sample
businesses there and seeds the database from the demo snapshot; set
`PW_SCHEDULE_HOURS=6` to have it refresh from NIST and CISA every 6 hours.

Health check: `GET /healthz`.

Optional secrets: `PW_SECRET_KEY` (keeps forms working across restarts),
`NVD_API_KEY` (faster NVD downloads), `ANTHROPIC_API_KEY` (Claude summaries,
billed per use), SMTP settings for emailed briefs.

## Render (all in the browser)

1. Render dashboard: New > Blueprint, connect GitHub, pick this repo.
2. Render reads `render.yaml`: a Starter web service on the
   `product/patch-watch` branch with a 1 GB disk at `/app/var`.
3. Fill in the optional secrets it asks for, or leave them empty.
4. Every push to the branch redeploys.

## Fly.io (command line)

```bash
fly launch --no-deploy        # keep the fly.toml in this repo; pick an app name
fly volumes create patch_watch_data --size 1
fly secrets set PW_SECRET_KEY=$(openssl rand -hex 32)
fly deploy
```

## Railway

New project > Deploy from GitHub repo (it uses the Dockerfile). Add a volume
mounted at `/app/var` and the variable `PW_SCHEDULE_HOURS=6`.

## Your own laptop (free, works offline)

```bash
python3 main.py --demo        # or python3 main.py with internet
python3 api.py                # http://localhost:5001
```

For a conference, run it locally as the backup even if it is hosted: the demo
snapshot needs no internet.
