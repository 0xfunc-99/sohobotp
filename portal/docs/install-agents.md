# How to install the SohobOTP agent

The agent is the program that makes a computer ask for a SohobOTP code at sign-in. You install it
once on each computer. It then gets its settings from the portal by itself.

| Computer | Go to |
|---|---|
| Windows 10/11 or Windows Server | [Part A](#part-a-windows-one-computer) |
| Many Windows computers in Active Directory | [Part B](#part-b-many-windows-computers-group-policy) |
| Debian, Ubuntu, Raspberry Pi OS | [Part C](#part-c-debian-ubuntu-raspberry-pi-os) |
| Rocky, Alma, Red Hat | [Part D](#part-d-rocky-alma-red-hat) |

Then: [check that it works](#check-that-it-works), [problems](#problems),
[update](#update-an-agent), [uninstall](#uninstall).

In this guide `https://portal.example.com` stands for the address of your portal.

---

## Before you start

Do these once.

### 1. Check the network

| From | To | Port | Needed for |
|---|---|---|---|
| Every computer | the portal | TCP 443 | settings, and codes on Windows |
| Linux computers | the portal | UDP 1812 | codes on Linux |

- The computer's clock must be right. More than 5 minutes off and the portal refuses it.
- Linux computers do not need internet access, only the portal (agent 0.3.7 or later).
- Linux computers need a fixed IP address, and nothing between them and the portal may change it
  (no NAT, no proxy). Run the portal on a real Linux server, not on Docker Desktop.

### 2. Make a computer policy

The policy says which sign-ins need a code.

1. In the portal, open **Computers**, then **Computer policies**.
2. Create a policy, or open an existing one.
3. **For Windows**, tick:
   - **Install and update SohobOTP Sign-in automatically**. Without it, the computer has no code
     screen unless you install SohobOTP Sign-in by hand.
   - **Let users set up their code at sign-in**, to show the QR code on the sign-in screen.
   - **Also local Windows accounts**, if the users are not in Active Directory.
4. **For Linux**:
   - Tick **Require a code on Linux machines** and choose a **RADIUS server group**.
   - Under **Protect**, choose SSH, sudo, Console login and su as you need.
   - Tick **Let users set up their code at sign-in** to show the QR code in the terminal
     (agent 0.3.6 or later).
5. Save.

> **Keep a way in.** Before you protect a computer, make sure one administrator account does not
> need a code. Windows: **Account never asked for a code**. Linux: `root` never needs one, and
> neither do members of the groups under **Groups never asked for a code**.

---

## Part A: Windows, one computer

### Step 1. Download the agent

1. In the portal, open **Add a computer**.
2. Choose the policy under **Endpoint group**.
3. Under **New machines**, choose **An administrator approves each machine**.
4. Check that **Portal address** is the address the computers use.
5. Click **Download for Windows (Intel/AMD)**. For an ARM computer: **Download for Windows on ARM**.

The file contains a secret token. Give it only to the person who installs it, and delete it
afterwards.

### Step 2. Install it

1. Copy the file to the computer.
2. Double-click it and choose **Yes** when Windows asks for administrator rights.
3. Wait for `Enrolled as endpoint …`.

### Step 3. Approve the computer

1. In the portal, open **Computers** and click the new computer.
2. Check the name and the address, then click **Approve**.

**Until you approve it, it gets no policy.** After that it takes about a minute.

### Step 4. Check it

Open PowerShell as administrator:

```powershell
& "$env:ProgramFiles\SohobOTP\Agent\sohobotp-agent.exe" status
```

You want to see `State: active` and `Configuration: version …, applied`.

### Step 5. Sign in with a code

1. Keep your administrator session open. Test with another account, for example over Remote Desktop.
2. Type the user name and the **Windows password**. A PIN does not work for setting up a code.
3. A user without a code sees a QR code. Scan it with an authenticator app (Google Authenticator,
   Microsoft Authenticator) and type the 6 digits.
4. From then on, sign in with the password and the code.

### Windows Server

The steps are the same. Windows Server 2022 is tested automatically. 2016, 2019 and 2025 should work
but are not tested yet: try one server first, with a snapshot. Windows Server 2012 R2 and older are
not supported. Do not start with a domain controller or Server Core.

---

## Part B: many Windows computers (Group Policy)

1. In the portal, open **Add a computer** and go to **Many Windows computers at once: Group Policy
   kit**.
2. Choose the policy, how many days the kit works, and the maximum number of computers.
3. Under **New computers**, choose an option with approval: every domain user can read the kit.
4. Click **Download the Group Policy kit (.zip)** and unpack it.
5. Copy the folder to `\\<your domain>\NETLOGON\SohobOTP`.
6. On a domain controller, open **Group Policy Management**. Right-click a **test OU** with one or two
   computers, choose **Create a GPO in this domain, and Link it here…** and name it `SohobOTP agent`.
7. Right-click the GPO, choose **Edit** and go to **Computer Configuration > Policies > Windows
   Settings > Scripts (Startup/Shutdown) > Startup**. Click **Add** and type:

   ```text
   \\<your domain>\NETLOGON\SohobOTP\Install-SohobOTP.cmd
   ```

8. In the same GPO, enable **Computer Configuration > Policies > Administrative Templates > System >
   Logon > Always wait for the network at computer startup and logon**.
9. Restart a test computer. It appears in the portal under **Computers** after a minute or two.
10. Test a sign-in, then link the GPO to the other OUs.

The result on each computer is in `C:\ProgramData\SohobOTP\gpo-install.log`. The `README.txt` in the
kit has the same steps with your own addresses.

---

## Part C: Debian, Ubuntu, Raspberry Pi OS

> **Keep a second window open as `root` until you have tested a sign-in.** If something is wrong, you
> can still fix it from there.

### Step 1. Make an install link

1. In the portal, open **Add a computer**.
2. Choose the policy under **Endpoint group**, and **An administrator approves each machine**.
3. Click **Install link: Debian/Ubuntu package (Intel/AMD)**. For a Raspberry Pi or an ARM machine:
   **(ARM, Raspberry Pi)**.

Not sure which one? Run this on the machine: `amd64` is Intel/AMD, `arm64` is ARM.

```bash
dpkg --print-architecture
```

### Step 2. Install it

1. Connect to the machine, for example with PuTTY.
2. Copy the **two lines** from the portal and paste them, one after the other. The first downloads the
   agent, the second checks the file and installs it.
3. Type the `sudo` password (or the root password) when asked.

The link works only once. If you need it again, make a new one.

### Step 3. Compare the address, then approve

1. On the machine, show its address:

   ```bash
   hostname -I
   ```

2. In the portal, open **Computers** and click the machine. Look at the address it enrolled from.
3. **Same address:** click **Approve**.
   **Another address** (for example `172.17.0.1`): do not approve yet, see [Problems](#problems).

### Step 4. Check it

```bash
sudo sohobotp-agent status
```

You want to see `State: active` and `Configuration: version …, applied`. It can take two minutes the
first time.

### Step 5. Sign in with a code

Open a **new** window and sign in as a normal user. Leave the root window open.

- **With "Let users set up their code at sign-in":** after the password, a QR code appears in the
  terminal. Scan it, then type the 6 digits. The window must be at least 80 columns by 24 lines, with
  a dark background. If the phone cannot read the code, type the key shown below it into the app.
- **Without it:** create the user first. In the portal, open the machine under **Computers**, click
  **Create a SohobOTP user for …** and scan the QR code there. The name must be the same as on Linux.

Close the root window only after this works.

---

## Part D: Rocky, Alma, Red Hat

As in Part C, with these differences:

- In step 1, click **Install link: Linux program (Intel/AMD)**, or **(ARM, Raspberry Pi)** for ARM.
  `uname -m` shows which one: `x86_64` is Intel/AMD, `aarch64` is ARM.
- Agents older than 0.3.7 also need the package `pam_radius` from EPEL and internet access.
- If the machine locks accounts after wrong passwords (`pam_faillock`), no QR code is shown at
  sign-in. Create those users in the portal.
- The QR code at sign-in is not tested with SELinux enforcing. If none appears, create the user in the
  portal.

---

## Check that it works

| Check | How |
|---|---|
| The agent is connected | `status` shows `State: active` and a new **Last check-in** |
| The policy arrived | `status` shows `Configuration: version …, applied` |
| The right code works | sign in with password and code |
| A wrong code is refused | sign in with a wrong code: it must fail |
| The way in without a code works | sign in with the account from [Before you start](#before-you-start) |

## Problems

| What you see | Why | What to do |
|---|---|---|
| `State: pending` | Nobody approved it | **Computers**, the computer, **Approve** |
| `No settings: …` in `status` | The portal says why it sends no policy | Do what the message says |
| Connected, but the policy does not change | The computer uses another policy | Look at its policy on its page in **Computers** |
| Windows: applied, but no code is asked | SohobOTP Sign-in is not installed | Tick **Install and update SohobOTP Sign-in automatically** in the policy |
| Windows: no QR code | The user has a code already, a PIN was typed, or it is off in the policy | Look at **Computers > Activity log**: it gives the reason |
| Linux: no QR code | The user has a code already, the agent is older than 0.3.6, or the account is newer than a minute | Look at **Computers > Activity log** |
| Linux: the right code is refused | The portal sees another address than the machine's own | In the portal, open **VPNs and devices**, click **Edit** next to the server that starts with `ep-`, correct its address, save, then **Apply configuration** |
| The clock differs by more than 5 minutes | Wrong time on the computer | Set the clock, then sign in again |
| `cannot reach the portal` | Network, firewall or certificate | Open the portal address from that computer. Check TCP 443 |

Logs on the computer:

- Windows: `C:\ProgramData\SohobOTP\agent\agent.log`
- Linux:

  ```bash
  sudo journalctl -u sohobotp-agent -n 50
  ```

## Update an agent

- **By itself:** choose a version under **Agent version** in the computer policy.
- **By hand:** download the agent again and run it on the computer. It keeps its place in the portal.

## Uninstall

**Windows**, PowerShell as administrator:

```powershell
& "$env:ProgramFiles\SohobOTP\Agent\sohobotp-agent.exe" uninstall
```

**Debian, Ubuntu, Raspberry Pi OS:**

```bash
sudo apt remove sohobotp-agent
```

**Other Linux:**

```bash
sudo sohobotp-agent uninstall
```

With **Tamper protection** in the policy, you need the computer's uninstall code: **Computers**, the
computer, **Show the uninstall code**. Then add `--code XXXX-XXXX-XXXX` to the
`uninstall` command. For the Debian package:
`sudo SOHOBOTP_UNINSTALL_CODE=XXXX-XXXX-XXXX apt remove sohobotp-agent`.

Last, delete the computer in the portal.
