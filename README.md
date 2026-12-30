# OB56 Helper API (Flask)

Terminal tool -> HTTP API. Every request asks the guest JWT API for a token using
`uid` + `pass`, then performs the action server side.

## Endpoints

| Action | URL |
|---|---|
| Add friend | `/add?uid=<uid>&pass=<pass>&player_uid=<target_uid>` |
| Join clan | `/guild?uid=<uid>&pass=<pass>&guild_id=<guild_id>` |
| Change nickname | `/name?uid=<uid>&pass=<pass>&name=<new_nickname>` |

Also accepted:
- `POST` with query string, form data or JSON body
- short path: `/add/<target_uid>`, `/guild/<guild_id>`, `/name/<nickname>`
- literal style without `?`: `/add=<target_uid>&uid=..&pass=..`
- same routes under `/api/...`

Example:

```
https://your-app.vercel.app/add?uid=8623016636&pass=3BF3...&player_uid=123456789
https://your-app.vercel.app/name?uid=8623016636&pass=3BF3...&name=NewNick
https://your-app.vercel.app/guild?uid=8623016636&pass=3BF3...&guild_id=12345
```

## Response

```json
{
  "ok": true,
  "action": "add",
  "uid": 19572583492,
  "status": 200,
  "url": "https://clientbp.ppmainecoonghj.com/RequestAddingFriend",
  "protobuf_hex": "...",
  "encrypted_hex": "...",
  "raw_hex": "...",
  "fields": { "1": 0 }
}
```

On failure:

```json
{ "ok": false, "action": "add", "error": "game endpoint HTTP 400",
  "detail": { "url": "...", "status": 400, "body": "BR_FRIEND_SELF" } }
```

`BR_FRIEND_SELF` = you tried to add yourself, `BR_FRIEND_ONLINE` = already friends,
etc. Those strings come straight from the game server.

## Deploy

### Vercel
Push these files to the repo root:

```
api/index.py
vercel.json
requirements.txt
app.py        (only for local / Render)
```

Vercel picks up `api/index.py` automatically (`vercel.json` routes everything there).
No env vars required. Optional: `JWT_API`, `CLIENT_HOST`, `LOGIN_HOST`,
`RELEASE_VERSION`, `HTTP_TIMEOUT`.

### Render
- Build: `pip install -r requirements.txt`
- Start: `gunicorn app:app --threads 8 --workers 1 --timeout 60`

### Local
```
pip install -r requirements.txt
python app.py     # http://127.0.0.1:5000
```
