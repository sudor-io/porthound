# Template feed

A feed delivers new checks and vulnerability data without a new PortHound release. It is
a folder on any web server. Every file is covered by a signature.

## Use a feed

```bash
porthound feed add https://example.com/porthound PUBLIC_KEY
```

```bash
porthound feed update
```

Its checks then run in every scan. A feed check with the same `id` as a built-in one
replaces it. If the signature or any file is wrong, nothing is installed. An older feed
cannot replace a newer one.

## Publish a feed

Make a key once. Keep `feed.key` secret and backed up: without it you cannot publish
updates that your users accept.

```bash
porthound feed keygen ~/porthound-feed-key
```

Put your files in a folder: `templates/*.yaml`, and if you like `systems/*.json` and
`vulndb.json` from `~/.local/share/porthound`, so your users need not download them from
the sources. Then sign it:

```bash
porthound feed build --key ~/porthound-feed-key/feed.key --from my-feed --to public
```

Upload `public`. For later changes, build into the same folder and upload it again.
