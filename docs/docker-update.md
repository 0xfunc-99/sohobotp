# Updating SohobOTP in Docker

This page explains how to move a running SohobOTP container to a newer version without losing
users, tokens, settings, computers or the audit trail.

**The idea in one sentence:** everything SohobOTP stores is in Docker *volumes*, not in the
container itself. You build a new image, start a new container on the **same volumes**, and keep
the old container stopped until you are sure the new one works.

What is kept in the volumes (and therefore survives an update):

| Folder in the container | What is in it |
| --- | --- |
| `/etc/multiotp` | users, tokens, groups, settings, the HTTPS certificate, and the portal data (`portal/`: administrators, audit trail, `portal.key`, computers, sign-in apps, API keys) |
| `/var/lib/mysql` | the MariaDB database, if you use it (Database page) |
| `/etc/freeradius` | RADIUS servers and clients |
| `/var/log/multiotp`, `/var/log/freeradius` | logs |

What comes from the image (and is replaced by the update): the programs themselves (portal,
multiOTP engine, nginx, PHP, FreeRADIUS) and the Windows Sign-in installers that are bundled in
the image. New installers are added to the portal automatically when the new container starts.

> The examples use the container name **`sohobotp`**. If yours has another name, use it
> everywhere instead. `docker ps -a` lists your containers.

---

## 1. Write down how your container was started

You will start the new container with the same ports and volumes. Print them:

```bash
docker inspect sohobotp --format 'Image: {{.Config.Image}}
Hostname: {{.Config.Hostname}}
Ports: {{json .HostConfig.PortBindings}}
Restart: {{.HostConfig.RestartPolicy.Name}}
Networks: {{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}
{{range .Mounts}}Volume: {{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}} -> {{.Destination}}
{{end}}'
```

Keep this output. Example:

```text
Ports: {"443/tcp":[{"HostIp":"","HostPort":"443"}],"1812/udp":[{"HostIp":"","HostPort":"1812"}],"1813/udp":[{"HostIp":"","HostPort":"1813"}]}
Volume: sohobotp-etc -> /etc/multiotp
Volume: sohobotp-db -> /var/lib/mysql
...
```

## 2. Make a backup

Stop the container first, so the database is not written while it is copied:

```bash
docker stop sohobotp
```

Then copy every volume of the container into one file in the current folder:

```bash
docker run --rm --volumes-from sohobotp -v "$PWD":/backup debian:trixie-slim \
  tar czf /backup/sohobotp-backup-$(date +%Y-%m-%d).tgz \
  /etc/multiotp /etc/freeradius /var/lib/mysql /var/log/multiotp
```

Make the file readable only by you:

```bash
chmod 600 sohobotp-backup-*.tgz
```

Keep this file somewhere safe. It contains `portal.key` and `engine.key`, which decrypt the
token secrets: **treat it like a password**. Without `portal.key`, administrators would have to
set up their authenticator app again.

## 3. Get the new version and build the image

First time (no copy of the source yet):

```bash
git clone https://github.com/0xfunc-99/sohobotp.git
cd sohobotp
```

Already have a copy:

```bash
cd sohobotp
git fetch origin
git switch main
git pull
```

**`git pull` only updates the branch you are on.** If you once switched to another branch
(for example to test something), `git pull` brings that branch up to date, not the latest
version, and the image you build is still old. Check which branch you are on and how recent it
is before you build:

```bash
git branch --show-current
git log -1 --format='%h %cd %s' --date=short
```

The first line must be `main` (or the branch you were told to install). `git switch main`
puts you back on it.

Build the image. The tag (`2026-12` here) is only a name for this version; use the date or the
version you are installing:

```bash
docker build -t sohobotp:2026-12 .
```

The build downloads Debian packages and takes several minutes. Your old container is not touched
while it runs.

> If the build stops with `permission denied` on `~/.docker/buildx`, run it with a writable
> folder: `BUILDX_CONFIG=/tmp/buildx docker build -t sohobotp:2026-12 .`

## 4. Swap the containers

Keep the old container, only rename it:

```bash
docker rename sohobotp sohobotp-old
```

Start the new container. `--volumes-from sohobotp-old` attaches **exactly the same volumes** as
the old container (named and unnamed), so nothing can be forgotten. Give the same ports as in
step 1:

```bash
docker run -d --name sohobotp \
  --volumes-from sohobotp-old \
  --hostname sohobotp \
  --restart unless-stopped \
  -p 443:443 \
  -p 1812:1812/udp -p 1813:1813/udp \
  sohobotp:2026-12
```

Adapt the ports to what step 1 printed:

- `--hostname`: you can keep the hostname step 1 printed; it only appears as the "created on"
  server of new users;
- a port bound to one address, like `{"HostIp":"192.168.1.10","HostPort":"443"}`, becomes
  `-p 192.168.1.10:443:443`;
- add `-p 80:80` only if the old container had port 80;
- if step 1 shows `Networks: host`, the old container used the server's own network: replace
  all the `-p ...` lines with `--network host`;
- if step 1 showed extra **networks** (other than `bridge`), connect them again, for example
  `docker network connect my-ldap-network sohobotp`.

> **Do not start both containers at the same time.** They share the same database files.
> The old one stays stopped from now on.

## 5. Check the new version

Wait about a minute (the first start sets up the services), then:

1. Look at the start log for errors:

   ```bash
   docker logs --tail 50 sohobotp
   ```

2. Open `https://<your server>/portal/` and sign in as usual. Your users, computers and
   settings should all be there.
3. Check the audit trail is intact:

   ```bash
   docker exec -u www-data sohobotp php /usr/local/bin/multiotp/portal/bin/portal-admin.php verify-audit
   ```

4. On the **Active Directory** page, click **Test connection** (if you sync users).
5. Sign in once through something that uses RADIUS or the Windows sign-in, to be sure codes are
   still accepted.

Computers with the SohobOTP agent reconnect by themselves: the portal keeps the same address,
certificate and keys. The agents are updated separately, from the computer policy
(**Agent version**), not by this Docker update.

## 6. Clean up (after a few days)

When everything has worked for a few days, remove the old container **without** `-v` (with
`-v`, Docker would delete unnamed volumes that the new container still uses):

```bash
docker rm sohobotp-old
```

Remove old images you no longer need:

```bash
docker image ls
docker image rm <old image name or ID>
```

> Next time you update, the current container is `sohobotp` again: repeat from step 1.
> `--volumes-from` keeps working after `sohobotp-old` has been removed, because the volumes
> are now attached to the new container.

---

## Going back to the old version

If the new version does not work, go back to the old container. It still has everything:

```bash
docker stop sohobotp
docker rm sohobotp
docker rename sohobotp-old sohobotp
docker start sohobotp
```

If the new version had already changed the database (for example after a sync or new sign-ins)
and the old version does not start properly with it, restore the backup from step 2 into the
volumes, with the container stopped:

```bash
docker stop sohobotp
docker run --rm --volumes-from sohobotp -v "$PWD":/backup debian:trixie-slim \
  sh -c 'rm -rf /etc/multiotp/* /etc/freeradius/* /var/lib/mysql/* && tar xzf /backup/sohobotp-backup-YYYY-MM-DD.tgz -C /'
docker start sohobotp
```

Replace `YYYY-MM-DD` with the date in your backup's file name. This puts back exactly what was
there before the update; anything done after the backup (new users, sign-ins in the audit trail)
is lost.

---

## Updating a plain multiOTP container to SohobOTP

A container made from the original `multiotp/multiotp-open-source` image uses the same folders
(`/etc/multiotp`, `/etc/freeradius`, logs), so the same steps work: back up, build SohobOTP,
start it with `--volumes-from` the old container. The portal starts empty; create the first
administrator as described in [portal/README.md](../portal/README.md#first-administrator):

```bash
docker exec -it sohobotp php /usr/local/bin/multiotp/portal/bin/portal-admin.php create --username=admin --role=superadmin
```

Your multiOTP users and tokens are kept and appear on the portal's Users page.

## Questions

- **I updated but the portal still looks old.** Almost always the image was built from an old
  branch: see the note in step 3 (`git branch --show-current`). Check also that the container
  runs the new image: `docker inspect sohobotp --format '{{.Config.Image}} {{.Created}}'` must
  show the tag you just built and today's date. Then reload the page with Ctrl+F5 (Cmd+Shift+R
  on a Mac) so the browser does not keep the old styles.

- **Do I lose my users or tokens?** No. They are in `/etc/multiotp` (or MariaDB in
  `/var/lib/mysql`), which the new container uses as it is.
- **Do users have to scan a new QR code?** No. Token secrets, `engine.key` and `portal.key` stay
  in the volume.
- **Does the HTTPS certificate change?** No, it is in `/etc/multiotp/certificates`.
- **Can I update while people are signing in?** Sign-ins fail during the minute between
  `docker stop` and the new container being ready. Plan the update outside working hours.
