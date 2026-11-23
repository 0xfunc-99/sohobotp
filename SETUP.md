# SohobOTP — setup guide

SohobOTP adds a one-time code (two-factor authentication) to Windows sign-in, Linux SSH/sudo,
VPNs and other RADIUS devices. It has three parts:

| Part | Runs on | What it does |
|---|---|---|
| **SohobOTP portal** (with FreeRADIUS) | one Linux server | users, codes, policies, RADIUS; the admin website |
| **SohobOTP agent** | every protected Windows or Linux machine | gets its policy from the portal and applies it |
| **SohobOTP Sign-in** | every protected Windows machine | the code field on the Windows sign-in screen |

```
   Portal server (site A)              Linux machine (site B)        Windows machine (site C)
 ┌──────────────────────────┐      ┌───────────────────────┐     ┌───────────────────────┐
 │ SohobOTP portal          │◄─────│ SohobOTP agent        │     │ SohobOTP agent        │
 │ https://PORTAL_IP/portal │ 443  │ SSH / sudo ask a code │     │ SohobOTP Sign-in      │
 │ FreeRADIUS               │◄─────│ (pam_radius)          │     │                       │
 └──────────────────────────┘ 1812 └───────────────────────┘     └──────────┬────────────┘
              ▲                                                    443       │
              └──────────────────────────────────────────────────────────────┘
```

In this guide, replace **`PORTAL_IP`** with the IP address (or DNS name) of your portal server.

## Contents of this kit

| Folder / file | What |
|---|---|
| `SETUP.md` | this guide |
| `agent/linux-amd64/sohobotp-agent` | Linux agent for Intel/AMD machines |
| `agent/linux-arm64/sohobotp-agent` | Linux agent for ARM machines (Raspberry Pi 4/5, ARM servers) |
| `agent/windows/sohobotp-agent.msi` | Windows agent installer (setup window, or silent for Group Policy) |
| `agent/windows/sohobotp-agent.exe` | Windows agent without installer |
| `windows-signin/SohobOTPSignIn.msi` | SohobOTP Sign-in installer (the code field on the Windows sign-in screen) |
| `windows-signin/arm64/SohobOTPSignIn_arm64.msi` | the same for Windows on ARM (Windows in Parallels/UTM on a Mac with Apple chip, Snapdragon laptops) |
| `source/` | full source: portal, agent, SohobOTP Sign-in (`source/windows-signin`) |
| `SHA256SUMS` | checksums (`shasum -a 256 -c SHA256SUMS`, or `Get-FileHash` on Windows) |

Version: agent 0.3.0 (tamper protection, self-update with a release key, Group Policy kit),
SohobOTP Sign-in 1.0.3. The Windows installers were built and tested
on Windows Server 2022 (36 automatic checks, see step 5).

---

## Step 1 — Prepare the portal server

You need a **Linux server** (Debian/Ubuntu recommended) with **Docker**, 2 CPU, 2 GB RAM, 20 GB
disk, internet access during installation, and a **fixed IP address**.
Do not use Docker Desktop on Mac/Windows for the portal: it hides the machines' real IP
addresses, which the portal needs.

Install Docker (Debian/Ubuntu):

```bash
sudo apt-get update && sudo apt-get install -y docker.io unzip
```

Copy the kit to the server and unpack it:

```bash
scp SohobOTP-Setup-Kit.zip you@PORTAL_IP:~/
ssh you@PORTAL_IP
unzip SohobOTP-Setup-Kit.zip && cd SohobOTP-Setup-Kit
```

Open the firewall of the server (example with ufw):

```bash
sudo ufw allow 443/tcp     # portal website, agents, Windows sign-in
sudo ufw allow 1812/udp    # RADIUS: Linux machines and VPN devices
sudo ufw allow 80/tcp      # optional: redirects to https
```

## Step 2 — Build and start the portal

```bash
cd source
sudo docker build -t sohobotp-portal .
```

The first build downloads the Debian packages and takes 10–20 minutes. Then start it:

```bash
sudo docker run -d --name sohobotp --restart unless-stopped --network host \
  -v sohobotp-etc:/etc/multiotp -v sohobotp-radius:/etc/freeradius \
  -v sohobotp-log:/var/log/multiotp -v sohobotp-db:/var/lib/mysql sohobotp-portal
```

Wait one minute, then check that it runs: `sudo docker logs sohobotp | tail`.

All data lives in the Docker volumes `sohobotp-etc`, `sohobotp-radius`, `sohobotp-log` and
`sohobotp-db` (MariaDB, when used);
back them up (including `/etc/multiotp/portal/portal.key`, without which encrypted secrets
cannot be read after a restore).

## Step 3 — Certificate for the portal address (automatic)

Nothing to do: at every start the portal makes its own small certificate authority (once, kept
in the `sohobotp-etc` volume) and an HTTPS certificate for **this server's IP addresses**. With
`--network host` it sees the server's real addresses. Every agent from **Download agent** has
that authority built in, so it trusts the portal with nothing to copy. A new IP address is
added to the certificate at the next start; old ones are kept.

Check it (replace the address with your server's):

```bash
sudo docker logs sohobotp 2>&1 | grep sohobotp-cert
echo | openssl s_client -connect 192.168.10.5:443 2>/dev/null | openssl x509 -noout -ext subjectAltName
```

**Machines reach the portal by another name** (a DNS name, a NAT or public address): add it,
then restart the container. Either in the `docker run` command, before the image name:
`-e SOHOBOTP_CERT_NAMES=portal.example.com,203.0.113.7`, or in a file:

```bash
sudo docker exec sohobotp sh -c 'echo portal.example.com >> /etc/multiotp/portal/certificate-names'
sudo docker restart sohobotp
```

**Browser warning:** the browser does not know the portal's authority. Accept the warning once,
or import it into the browser (and on Windows machines used for the portal):

```bash
sudo docker cp sohobotp:/etc/multiotp/certificates/sohobotp-ca.pem ./ca.pem
```

**Your own certificate** (for example from a public authority, for a DNS name): put it in
`/etc/multiotp/certificates/multiotp.crt` and `multiotp.key` in the container, delete
`/etc/multiotp/certificates/sohobotp-managed`, and run `nginx -s reload`. The portal never
replaces a certificate it did not make. With your own private authority, also paste that
authority's certificate in **Download agent → CA certificate of the portal**.

## Step 4 — First administrator and portal settings

Create the first administrator; it prints a temporary password:

```bash
sudo docker exec -it sohobotp php /usr/local/bin/multiotp/portal/bin/portal-admin.php create --username=admin --role=superadmin
```

Open **`https://PORTAL_IP/portal/`** in a browser — always with the same address the machines
will use. The browser warns about the test certificate the first time (accept it, or import
`ca.pem` into the browser). Sign in, set up your authenticator app (QR code), choose your own
password.

Then, in the portal:

1. **Users** → *New user*: create test users and scan their QR codes with an authenticator app
   (Google/Microsoft Authenticator, FreeOTP). Linux users must have the **same user name** as on
   the Linux machines. Use the login format **Code only** for a first test.
2. **RADIUS servers** → *New group*, e.g. "Linux servers" (defaults are fine).
3. **Endpoints** → *Endpoint groups* → *New group*:
   - for Linux: **Require a code on Linux machines** on, RADIUS server group "Linux servers",
     protect **SSH** and **sudo**, keep `mfa-breakglass` as excluded group, leave
     "RADIUS servers" empty;
   - for Windows: sign-in "Local and remote desktop, other sign-in options too" for the first
     test, and a break-glass account such as `PC01\breakglass`.
4. **Endpoints** → *Enrol endpoints* → *Create token*: choose the group, "Maximum machines",
   and **"An administrator approves each machine"** for a test. The next page shows the
   **token** (only once — copy it) and the **pin**, and the ready install commands. The pin is
   also always at the bottom of the *Enrol endpoints* page.

   **Simpler: Download agent.** The portal page **Download agent** makes the agent for one
   machine type with everything built in: the portal address, a new token, the pin and the
   portal's CA certificate. Choose the group and limits, check the portal address (the one the
   machines will use), press *Download for Windows* or *Download for Linux*, and run the file on
   the machine: Windows, double-click and allow administrator rights (or `…exe install` from an
   administrator prompt); Linux, `chmod +x sohobotp-agent-… && sudo ./sohobotp-agent-… install`.
   No options, no `ca.pem` to copy. The file contains the token: give it only to whoever
   installs it and delete it afterwards (the installed agent does not keep the token; a lost
   file is stopped by revoking its token under *Enrol endpoints*). If a button is greyed out,
   the portal has no agent program for that system yet: on the portal server,
   `portal-admin.php agent-program-add --file=sohobotp-agent-linux-amd64 --os=linux --arch=amd64`
   (the files of this kit's `agent/` folder; a Docker image built after
   `sh agent/tests/run-in-docker.sh` already contains them). Steps 6 and 7 describe the
   classic way with commands; SohobOTP Sign-in (step 5) is still installed separately.

## Optional — Users set up their own code (before you push the agents)

Two ways, both only for users from Active Directory who have no authenticator yet, and only
once (a stolen password is not enough to replace someone's code; for a new phone, open the
user in the portal and press **Allow a new self-service set-up**):

- **Web page:** portal → **Users → Self-service set-up** → open it for some days (optionally
  only from your office/VPN networks) and send the link (`https://PORTAL_IP/portal/enrol.php`).
  Users sign in with their work password, scan the QR code, type the first code. The page
  lists who has finished.
- **On the Windows sign-in screen:** computer policy → **Let users set up their code at
  sign-in** (on in the Desktops and Laptops templates). A user without an authenticator who
  types the right Windows password sees a QR code on the sign-in screen, scans it, types the
  code and is signed in. Needs SohobOTP Sign-in from this release.
- **Local Windows accounts too** (no Active Directory, e.g. a small office): also tick **Also
  local Windows accounts** in the computer policy. The computer checks the Windows password
  itself (it is not sent to the portal); after the first right code the portal creates the
  SohobOTP user (same name). Only for accounts the computer reported to the portal, with no code
  yet, and never for a name that is a directory user. Needs SohobOTP Sign-in 1.0.3 or later.

Order for a rollout: sync Active Directory → open the web page and send the link → push the
agent and SohobOTP Sign-in → whoever did not do it sets it up at their next Windows sign-in.

## Step 5 — Windows: SohobOTP Sign-in installer (ready-built)

The kit contains **`windows-signin\SohobOTPSignIn.msi`**, ready to install (step 6). It was
compiled and tested on a Windows Server 2022 machine on GitHub (private repository
`0xfunc-99/sohobotp`, workflow *windows*): install, registration as a Windows sign-in provider,
the agent writing its settings, uninstall — 36 checks, all passed.

The installers are not code-signed yet: Windows may show *"Windows protected your PC"* or
*unknown publisher*. Check the file with `SHA256SUMS` (`Get-FileHash`), then *More info* →
*Run anyway*.

To build it yourself instead (only after changing its source): push the source to your
private GitHub repository and download *signin-windows* from the *windows* run under
*Actions*, or on a Windows PC with **Visual Studio 2022** ("Desktop development with C++",
plus the v142 build tools with ATL and Spectre-mitigated libraries), **Git** and the
**WiX Toolset 3.14**, in **Developer PowerShell for VS 2022** inside `source\windows-signin`:

```powershell
.\get-php.ps1
msbuild SohobOTPSignIn.sln /m /p:Configuration=Release /p:Platform=x64
```

The installer is then `WixInstall\multiOTPCredentialProviderInstaller\bin\x64\Release\SohobOTPSignIn.msi`.

## Step 6 — Windows machine

**Use a test virtual machine with a snapshot first** — this changes the Windows sign-in screen.
Create the break-glass account (`net user breakglass <password> /add` as administrator), keep a
second session open while testing.

**Simplest: one download with everything inside.** The portal image ships SohobOTP Sign-in
(`windows-signin/dist`) and downloads Microsoft's Visual C++ runtime while it is built; at its
first start the portal adds both under **Computers → Windows sign-in installers** (an installer
you add there yourself is never replaced). **Download for Windows** on the **Download agent**
page then gives one file with the agent, Sign-in and the runtime inside (the page says "with
SohobOTP Sign-in …"; it needs agent programs built from this version). Run it as administrator on the computer: the agent
enrols, keeps the installers in its own folder, and installs Sign-in together with its settings
as soon as its first configuration arrives (after the approval, when the token needs one).
Nothing to sign for this: the administrator who runs the file chooses to install what came with
it. Updating Sign-in later on many computers is the automatic way below.

**Automatic install and updates from the portal.** The agent runs these installers as SYSTEM,
so it accepts only installers signed with the same offline release key as the agent itself.
On the computer that keeps the release key, sign each installer from this kit (and Microsoft's
Visual C++ runtime, from https://aka.ms/vs/17/release/vc_redist.x64.exe, with its file version):

```bash
K=~/SohobOTP-release-key/release-private.key
sohobotp-agent release sign-package --key $K --file windows-signin/SohobOTPSignIn.msi --kind signin --arch amd64 --version 1.0.2.0 --out SohobOTPSignIn.msi.sig.json
sohobotp-agent release sign-package --key $K --file windows-signin/arm64/SohobOTPSignIn_arm64.msi --kind signin --arch arm64 --version 1.0.2.0 --out SohobOTPSignIn_arm64.msi.sig.json
sohobotp-agent release sign-package --key $K --file vc_redist.x64.exe --kind vcredist --arch amd64 --version 14.40.33810.0 --out vc_redist.x64.exe.sig.json
```

Then, on the portal server, add each installer with its signature file (or upload both on the
page **Computers → Windows sign-in installers**):

```bash
A="sudo docker exec sohobotp php /usr/local/bin/multiotp/portal/bin/portal-admin.php"
sudo docker cp windows-signin/SohobOTPSignIn.msi sohobotp:/tmp/ && sudo docker cp SohobOTPSignIn.msi.sig.json sohobotp:/tmp/
$A signin-package-add --file=/tmp/SohobOTPSignIn.msi --signature=/tmp/SohobOTPSignIn.msi.sig.json
```

Then tick **Install and update SohobOTP Sign-in automatically** in the computer policy. A
double-click on the agent from **Add a computer** now installs the agent, the Visual C++ runtime
(if missing) and SohobOTP Sign-in for the computer's processor (Windows on ARM included), and
writes its settings. The agent checks each installer's release signature, size and SHA-256.
Adding a newer Sign-in later (signed with `--version 1.0.3.0`) updates those computers at their next
check-in; an older one is never installed over a newer one. The computer's page shows the
installed version. Steps 1 and 2 below are then not needed.

1. Install **Microsoft Visual C++ Redistributable 2015–2022 x64**
   (https://aka.ms/vs/17/release/vc_redist.x64.exe).
2. Install **SohobOTP Sign-in**: run `windows-signin\SohobOTPSignIn.msi` from the kit. Its own settings pages
   can be left as they are: the agent replaces them with the right values.
3. Copy `ca.pem` to `C:\SohobOTP\ca.pem`.
4. Install the **SohobOTP agent**: double-click `agent\windows\sohobotp-agent.msi` and fill in the
   window (portal address `https://PORTAL_IP`, token, pin, `C:\SohobOTP\ca.pem`) — or silently,
   as administrator:

   ```powershell
   msiexec /i sohobotp-agent.msi /qn PORTAL=https://PORTAL_IP TOKEN=<token> PIN=<pin> CAFILE=C:\SohobOTP\ca.pem
   ```

5. In the portal, **Endpoints** → the new machine → **Approve**.
6. Check: `& "C:\Program Files\SohobOTP\Agent\sohobotp-agent.exe" status` shows
   "Configuration: version 1, applied". Sign out and sign in with password + code.

### Many Windows computers: the Group Policy kit

For computers in Active Directory you do not visit each one. In the portal: **Add a computer** →
**Many Windows computers at once: Group Policy kit** → choose the computer policy → **Download
the Group Policy kit (.zip)**. Unzip it and follow its `README.txt` (six steps): copy the folder
to `\\<your domain>\NETLOGON\SohobOTP`, create a Group Policy for the OU, name
`Install-SohobOTP.cmd` as **computer startup script**, restart a test computer. Each computer
then installs the agent by itself at its next start and appears under **Computers**; with
**Install and update SohobOTP Sign-in automatically** in the policy, the agent installs Sign-in
too. The kit's token is readable by every domain user, so keep **approved automatically when
the computer is in Active Directory** (the default). The kit works for the number of days you
choose (up to 365); after that only *new* computers need a new kit.

(The classic way still works: deploy both MSIs with Group Policy, silent command above or
Software Installation with a transform.)

### Tamper protection: users cannot switch the code off

A user who is administrator of their own computer could uninstall the agent or SohobOTP
Sign-in. To stop that, tick **Tamper protection** in the computer policy (Computers → Computer
policies → the policy). Computers with agent 0.3.0 or later then, within a minute or two:

- only uninstall the agent with **that computer's uninstall code**. You find it in the portal:
  Computers → the computer → **Show the uninstall code** (your look at it is recorded). On the
  computer, as administrator:
  `"C:\Program Files\SohobOTP\Agent\sohobotp-agent.exe" uninstall --code XXXX-XXXX-XXXX`
  (Linux: `sudo sohobotp-agent uninstall --code XXXX-XXXX-XXXX`);
- lock the agent's Windows service: an administrator cannot stop, disable or delete it, and the
  Uninstall buttons of the agent and of SohobOTP Sign-in disappear from Windows' list of programs;
- put back what is changed by hand: Sign-in's settings, and SohobOTP Sign-in itself if it is
  removed (needs **Install and update SohobOTP Sign-in automatically** in the same policy);
- tell you: uninstall attempts, the service stopped, the agent killed, settings changed. They
  show on the computer's page under **Alerts from this computer**, the computer is marked
  "needs attention" in the list, and each alert is in the audit trail.

To take the protection off a computer without the code, untick it in the policy (or move the
computer to a policy without it): it is lifted at the next check-in. Honest limit: someone with
administrator rights and enough determination can still get around it (for example by starting
the computer from a USB stick); the point is that it cannot be done by accident or unnoticed
while the computer is online. A protected computer that stays **Offline** deserves a look.

### Agent updates from the portal (release key)

Agents update themselves, but only to programs **signed with your release key**, so nobody who
breaks into the portal can make your computers run something else.

1. Once, on the computer where you build (not the portal server):
   `AGENT_VERSION=0.3.0 sh agent/packaging/release.sh`. The first run creates the key in
   `~/SohobOTP-release-key`. **Back that folder up** (USB stick, password manager) and never copy
   `release-private.key` to the portal: if it is lost, every computer needs a new agent by hand.
2. Give the release to the portal:

   ```bash
   A="sudo docker exec sohobotp php /usr/local/bin/multiotp/portal/bin/portal-admin.php"
   sudo docker cp agent/dist/release-0.3.0 sohobotp:/tmp/release
   $A release-key-set --key="$(cat agent/dist/release-0.3.0/release-public.key)"   # first time only
   $A agent-release-add --dir=/tmp/release
   ```

   **Add a computer** now hands out this agent.
3. In each computer policy choose **Agent version** 0.3.0: computers with an older agent *that
   was built with your key* update within a minute or two.
4. Agents from before the release key (0.2.0 and older) cannot update themselves; their page in
   the portal says so. Once per such computer: download the agent again from **Add a computer**
   and run it there (double-click, or `sohobotp-agent-….exe install`). It sees that the computer
   is already enrolled, replaces the old program and keeps the enrolment. From then on updates
   are automatic. For the next version: step 1 with the new number, steps 2 and 3.

## Step 7 — Linux machine

Debian/Ubuntu or RHEL/Rocky 8/9 with systemd. **Keep a root session open** and put your own
account in the break-glass group before installing:

```bash
sudo groupadd -f mfa-breakglass && sudo usermod -aG mfa-breakglass $USER
```

Install the RADIUS module first (the agent installs it too, but a fresh machine is faster and
clearer this way):

```bash
# Debian / Ubuntu
sudo apt-get update && sudo apt-get install -y libpam-radius-auth
# Rocky / Alma (RHEL: enable EPEL with subscription-manager first)
sudo dnf install -y epel-release && sudo dnf install -y pam_radius
```

On Rocky/RHEL with SELinux on (`getenforce` says `Enforcing`), the agent turns on the SELinux
switch `authlogin_radius` (otherwise SSH and sudo cannot reach the RADIUS server). Check it
afterwards with `getsebool authlogin_radius` (`--> on`).

Copy `agent/linux-amd64/sohobotp-agent` (or `linux-arm64`; `uname -m` says `x86_64` or
`aarch64`) and `ca.pem` to the machine, then:

```bash
sudo install -m 0755 sohobotp-agent /usr/local/sbin/sohobotp-agent
sudo sohobotp-agent install --portal https://PORTAL_IP --token <token> --pin <pin> --ca-file ./ca.pem
```

Approve the machine in the portal (**Endpoints** → machine → **Approve**), then:

```bash
sudo sohobotp-agent run --once
sudo sohobotp-agent status
```

It shows "version 1, applied". From another terminal: `ssh <user>@<machine>` asks for the
password, then **code:**. The agent installs `libpam-radius-auth` (Debian/Ubuntu) or
`pam_radius` (RHEL/Rocky, from EPEL) if missing.

## Optional — Keep Symantec VIP running during the migration

Your VPNs, firewalls and other RADIUS devices can point to SohobOTP right away, even before
every user has a SohobOTP authenticator. On a **server group with forwarding on**, SohobOTP
checks the users who are **on SohobOTP**, and forwards everybody else's login, unchanged, to
your **Symantec VIP Enterprise Gateway** (its answer, including a "security code" challenge,
goes back to the device).

1. On the **Symantec VIP Enterprise Gateway** (validation server): add the SohobOTP server's IP
   address as a **RADIUS client** and choose a shared secret (8–128 characters, no quotes,
   backslash, `$`, `%` or spaces).
2. Portal → **RADIUS servers** → *Symantec VIP migration* → **Settings**: the gateway's IPv4
   address, port (usually 1812) and that shared secret; optionally a second gateway (fail-over).
   **Save**, then **Apply configuration**.
3. *Test the Symantec VIP server* on the same page with a Symantec user: "accepted" (or a
   challenge) means the address and secret are right.
4. Edit the server group of the devices (e.g. *VPN gateways*) and tick **Forward users who are
   not on SohobOTP yet**. Users who already use SohobOTP (hardware token, or a SohobOTP login
   before) are moved to SohobOTP automatically the first time.
5. Move users as they get their authenticator: enrolling an authenticator or assigning a
   hardware token in the portal moves them; or **Move to SohobOTP** on the user page, or select
   users in **Users** → *With selected* → **Move to SohobOTP**. **Send back to Symantec VIP**
   undoes it. Moves take effect at the next login (no restart).
6. **RADIUS servers** → *Diagnostics* → *Forwarded to Symantec VIP* lists the forwarded logins.
   When nobody is left on Symantec, untick the option and remove the gateway.

Good to know: a user on SohobOTP with a wrong code is refused (never retried at Symantec); a
user who is not on SohobOTP is refused when the gateway does not answer; users SohobOTP does
not know at all are forwarded.

## Optional — Many users, and a second appliance

- **Many users** (thousands to 100,000): portal → **Database** → *Use MariaDB on this
  appliance* (or another MariaDB/MySQL server). RADIUS keeps working during the move; the
  files stay as a backup (the volume `sohobotp-db` of step 2 keeps the database).
- **Second appliance (high availability)**: install a second portal server exactly like
  steps 1–3 (with its own certificate), and allow TCP
  3306 and 443 between the two. On the first one (data already in MariaDB): **High
  availability** → *Create the pairing code* (its own IP, the second one's IP). On the
  second one: **High availability** → *Join as secondary* → paste the code. Add the second
  appliance as another RADIUS server on your VPNs. If the first one fails: on the second
  one, *Promote to primary now* (or set automatic promotion after some minutes).

## Optional — Test on a Mac (Windows on ARM)

A Mac with an Apple chip runs only the ARM version of Windows, whose sign-in screen cannot
load the normal (x64) SohobOTP Sign-in. Use the ARM64 installer instead; everything else is
the same. Real offices with Intel/AMD PCs use `SohobOTPSignIn.msi`: test it once on such a PC
before rolling out.

1. **Windows 11 ARM virtual machine**: VMware Fusion (free for personal use; *File → New →
   Get Windows from Microsoft*, then install *VMware Tools* from the *Virtual Machine* menu),
   Parallels Desktop (Windows is offered in its first window; paid, free trial) or UTM (free,
   with the Windows 11 ARM image from Microsoft).
   Take a **snapshot** before installing SohobOTP, and create the break-glass account
   (step 6).
2. **Portal on the same Mac** (steps 1-4 with Docker Desktop). The virtual machine reaches the
   Mac at its host address: Parallels usually `10.211.55.2`, UTM usually `192.168.64.1`
   (on Windows: `ipconfig`, the *Default Gateway*). VMware Fusion (network *Share with my
   Mac*): **not** the gateway (that is VMware's own router, ending in `.2`) but the Mac's
   address on that network, ending in `.1`: on the Mac, with the virtual machine running,
   `ifconfig vmnet8 | grep inet`. Check from Windows with `curl.exe -k https://ADDRESS/portal/`;
   if macOS asks whether Docker may accept incoming connections, allow it.
   Use that address as `PORTAL_IP` for the certificate (step 3) and as the portal address in
   **Add a computer**.
3. In Windows: install **Visual C++ Redistributable x64** (the x64 one; Windows on ARM runs it),
   then `windows-signin\arm64\SohobOTPSignIn_arm64.msi`, then the agent (**Add a computer** →
   *Download for Windows*: the normal agent, Windows on ARM runs it unchanged).
4. Test as in step 8 and on the computer's page (**Users on this computer**: search, *Code at
   sign-in*, *Code for admin actions*). Lock, sign out and sign in again in the virtual
   machine's window; Remote Desktop from the Mac works with the *Windows App*.

If the sign-in screen shows no code field: `status` of the agent says "applied"? Is the
ARM64 installer installed (Settings → Apps lists *SohobOTP Sign-in … (ARM64)*)? Restore the
snapshot if you are locked out.

## Step 8 — Test checklist

- [ ] Right code accepted, wrong code refused (Windows sign-in, SSH, sudo)
- [ ] Break-glass account / group gets in without a code
- [ ] Portal → **Endpoints**: machine online, inventory shown, configuration "up to date"
- [ ] Change the endpoint group (e.g. untick sudo): applied within 60 s (`run --once` to force)
- [ ] **RADIUS servers** → *Diagnostics*: test login and recent logins
- [ ] Server group → *Who may sign in*: only a user group (e.g. `VPN-Users`): a user outside it
      is refused with the right code, *Diagnostics* shows "refused: user group not allowed"
- [ ] Agent installed **before** SohobOTP Sign-in (Windows): `status` shows "failed", and the
      configuration is applied by itself within a few minutes after installing Sign-in
- [ ] Disable the machine in the portal: its check-ins are refused (on Windows only the
      break-glass account can then sign in; enable it again afterwards)
- [ ] Uninstall and reinstall a machine with a new token: it appears as a new machine
- [ ] Windows: unlock, Remote Desktop, offline login (if the group allows the offline cache)
- [ ] Tamper protection (policy ticked, agent 0.3.0): the computer's page says "protected";
      `sc stop SohobOTPAgent` and `sohobotp-agent.exe uninstall` are refused and appear as
      alerts in the portal; uninstall with the code from the portal works
- [ ] Self-update: add a newer signed release, choose it as Agent version, the computer's page
      shows the new version a minute or two later, sign-in still asks for the code
- [ ] Symantec VIP migration (if used): a Symantec user signs in through SohobOTP, a user
      moved to SohobOTP signs in with the SohobOTP code, *Forwarded to Symantec VIP* lists them

## Troubleshooting

| Problem | What to check |
|---|---|
| Agent: "portal's key does not match the pin" | wrong address or pin; delete the half-enrolled endpoint in the portal and install again |
| Agent: certificate error | `--ca-file` / `CAFILE` missing, or the certificate is not for `PORTAL_IP` |
| Machine "waiting for approval" | approve it in **Endpoints** |
| Linux: everyone refused | UDP 1812 blocked between the machine and the portal; **RADIUS servers** → *Diagnostics* |
| "clock skew" | set up NTP; clocks must be within 5 minutes |
| Logs | Linux: `journalctl -u sohobotp-agent`; Windows: `C:\ProgramData\SohobOTP\agent\agent.log`; portal: `sudo docker logs sohobotp` |
| Locked out of Linux | use the open root session or a break-glass account; `sudo sohobotp-agent uninstall` removes the PAM changes |
| Locked out of Windows | break-glass account, or restore the VM snapshot |
| Status says "failed" | the error is shown by `status`; the agent retries by itself (1, 2, 4 … 30 minutes), `run --once` retries now. Typical: SohobOTP Sign-in not installed yet, package lock, no EPEL |
| Check-ins refused "clock" after restoring a VM snapshot | the machine's clock is behind: wait for time sync (`w32tm /resync` on Windows, `chronyc makestep` on Linux) |
| Reinstalling a machine | uninstall (Windows MSI or `sohobotp-agent uninstall`) removes its identity; delete the old machine in the portal, then install with a new token |
| Uninstall says "the uninstall code is needed" | the computer has tamper protection: portal → Computers → the computer → **Show the uninstall code**, then `sohobotp-agent uninstall --code …`; or untick Tamper protection in its policy and wait for a check-in |
| "too many wrong uninstall codes" | five wrong codes: the computer refuses codes for 15 minutes |
| Computer page: "cannot update itself" | its agent was built without your release key: run a newer agent from **Add a computer** on it once (see *Agent updates from the portal*) |
| Group Policy kit: computer does not appear | on the computer read `C:\ProgramData\SohobOTP\gpo-install.log`; no file = the startup script did not run (`gpresult /r /scope computer`, restart, "Always wait for the network") |

## Limitations of this version

- **Windows is tested automatically, not yet by a person at the sign-in screen**: the
  installers, the agent and the settings it writes passed on Windows Server 2022, but
  signing in with password + code has to be tried on your test machine (step 6, with a
  snapshot and a break-glass account).
- The Windows installers are **not code-signed** (Windows warns about an unknown publisher).
- **Linux machines are identified by their IP address for RADIUS**: two Linux machines behind
  the same NAT address cannot both be protected; RADIUS across the internet needs a VPN.
- SSH passwords go through the keyboard-interactive prompt: scripts that send a password
  directly stop working on protected machines.
- Self-update needs agents built with **your release key** (`agent/packaging/release.sh`);
  agents from kits before 0.3.0 have none and are replaced once by hand.
- **Tamper protection slows a local administrator down and reports them; it cannot make
  removal impossible** for someone with administrator rights. On Windows it was tested
  automatically on Windows Server 2022; SohobOTP Sign-in's own installer does not ask for the
  code (the agent reinstalls Sign-in when the policy installs it automatically).
- Changes reach machines at their next check-in (60 s by default), not instantly.
- A disabled or deleted machine keeps its last configuration, and its sign-in requests are
  refused: on a disabled **Windows** machine only the break-glass account can sign in.
  Uninstall SohobOTP Sign-in (and the agent) to remove 2FA from a machine.
- Data is stored in files: fine for hundreds of machines; MariaDB/HA, REST API and the
  Raspberry Pi image are not built yet.

## Licences

SohobOTP is a Sohobcom product built with open-source software (multiOTP engine LGPL-3.0,
SohobOTP Sign-in derived from the multiOTP Credential Provider Apache-2.0, and others). The list
is in `source/LICENSES.md` and on the portal page **Licences**; keep these notices when
distributing SohobOTP.
