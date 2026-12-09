# Firewalls connection

## ZTP Disable

Ah, that explains it. What you are experiencing is a very common PAN-OS software caveat.
Even though changing the operating mode via the boot utility changes operational-mode to normal, the ZTP software daemon service is still running in the background and locking out your configuration changes. The hardware boot mode and the daemon flag are handled as two distinct backend variables.
To permanently kill the ZTP process and stop the "ZTP is in progress" loop, you must disable the service directly within the operational configuration.

The Fix: Kill the ZTP Daemon

Connect to the Console port or SSH into the management IP (192.168.1.1). Disregard the scrolling ZTP errors, press Enter to wake up the prompt, log in with your administrative credentials, and execute this explicit command:
```text
admin@PA-Firewall> set system ztp disable
```
Expected CLI Result:
```text
The firewall will be rebooted to disable ZTP mode. Do you want to continue? (y/n)
```
Press y to accept. The firewall will immediately reboot one final time.

## Virtual Router

In Palo Alto Networks PAN-OS, a Virtual Router (VR) is a software-defined routing engine running inside a single physical firewall. It functions identically to a VRF (Virtual Routing and Forwarding) instance on a Cisco router, allowing you to completely isolate routing tables, paths, and protocols between different interfaces.

Every Layer 3 interface on a Palo Alto firewall must be bound to a Virtual Router to forward traffic. By default, PAN-OS provides a single VR named default, but you can create multiple custom virtual routers to achieve advanced network architectures.

Core Functions of a Virtual Router

• Maintains Independent Routing Tables: Each VR has its own distinct routing information base (RIB) and forwarding information base (FIB).
• Handles Static and Dynamic Routing: A VR can independently run OSPF, BGP, RIP, and BFD, or hold thousands of static routing entries.
• Separates Network Spaces: You can place your corporate WAN interfaces into one VR and your internal horizontal LAN segments into another, keeping their routing paths completely isolated.

Why Use Multiple Virtual Routers? (Real-World Use Cases)


1. Preventing Asymmetric Routing in Multi-WAN Setups

If your company has two ISPs (e.g., AT&T and Comcast) and you want to ensure that traffic entering AT&T always replies out of AT&T, you can place each ISP into its own separate Virtual Router. This isolates the default paths and prevents the firewall from routing responses out of the wrong internet circuit.

2. Managing Overlapping IP Subnets (Company Mergers)

If your company acquires another organization and both networks heavily use the 192.168.10.0/24 subnet, plugging them into the same routing table will cause a collision. By placing the acquired network into a custom VR (e.g., VR-Acquisition), you keep the routing tables separate and use Inter-VR NAT to translate traffic between them safely.

3. Strict ISP Egress Control

In the horizontal peer link setup we discussed earlier, both firewalls likely have their own local internet gateways. If you want to ensure that Firewall 1's local network traffic never uses Firewall 2's internet path—even if a primary link fails—keeping their routes inside separate Virtual Routers guarantees logical isolation.

Inter-VR Routing: How Virtual Routers Talk to Each Other

While Virtual Routers isolate traffic by default, you frequently need to leak routes between them (e.g., allowing an internal user VR to access a shared management VR). Palo Alto handles this elegantly using Next-Hop VR Static Routes or a Logical Loopback Cable.

The Next-Hop VR Method (Most Common)

Instead of pointing a static route to a physical IP address, you point the static route to the name of the destination Virtual Router.
• Example in the GUI:
	• Destination: 10.20.0.0/16
	• Interface: (Leave blank)
	• Next Hop: Select Next VR from the dropdown menu.
	• Target VR: Select your peer virtual router name (e.g., VR-Internal).

Senior Engineer's Architecture Rule: Virtual Routers vs. Security Zones

A common point of confusion for engineers transitioning to Palo Alto is mixing up Virtual Routers and Security Zones.
• Virtual Routers handle Layer 3 topology logic. They determine if a path physically exists to a destination and where to forward the packet next.
• Security Zones handle Layer 4–7 policy enforcement. They determine if the traffic is actually allowed to pass through based on your security rules.
Takeaway: A packet crossing the firewall must pass both checks. It must successfully find a route via its assigned Virtual Router, and it must match a security rule that explicitly allows communication between the source and destination Security Zones.
Are you planning to run dynamic routing protocols (like OSPF or BGP) inside your Virtual Router to talk to your core switches, or are you keeping the layout simple with static routes? Use markdown bolding on your routing type preference so I can give you a tailored GUI example.

## Configure High Availability (HA)

To combine two Palo Alto firewalls into a single logical active/passive unit, you configure High Availability (HA) in Active/Passive mode. In this setup, one firewall actively processes all traffic while the second stays synchronized in real time and automatically takes over within seconds if the primary fails.

Critical Prerequisites Before Starting

Before configuring HA in the GUI, confirm these four baseline requirements:
1. Identical Hardware Models: Both firewalls must be the exact same hardware model (e.g., two PA-440s or two PA-880s—you cannot pair a PA-440 with a PA-880).
2. Matching PAN-OS & Content Versions: Both firewalls must run the exact same PAN-OS version, App-ID/Threat database version, and antivirus version.
3. Identical Licensing: Both firewalls must carry the same active subscriptions (Threat Prevention, URL Filtering, etc.).
4. Physical HA Cables: Connect the dedicated HA1 (Control Link) and HA2 (Data/Session Sync Link) ports directly between the two firewalls. (Note: On models like the PA-440 without dedicated HA ports, you convert two standard data ports—such as ethernet1/7 and ethernet1/8—to interface type HA first).

Step 1: Configure HA1 & HA2 Interfaces (If Using Data Ports)

(Skip this step if your model—like the PA-880—has dedicated physical HA1 and HA2 ports).
1. On both firewalls, go to Network > Interfaces > Ethernet.
2. Select your chosen control port (e.g., ethernet1/7), set Interface Type to HA, and click OK.
3. Select your chosen data sync port (e.g., ethernet1/8), set Interface Type to HA, and click OK.

Step 2: Configure Firewall 1 (Primary / Active)

1. Go to Device > High Availability > General.
2. Click the gear icon next to Setup:
	• Check Enable HA.
	• Group ID: Enter a matching number between 1 and 63 (e.g., 10).
	• Mode: Select Active-Passive.
	• Peer HA1 IP Address: Enter Firewall 2's HA1 IP (e.g., 192.168.255.2).
	• Backup Peer HA1 IP Address: (Optional) Enter Firewall 2's Management IP for control-link redundancy.
3. Click the gear icon next to Active/Passive Settings:
	• Passive Link State: Select auto (keeps passive data ports linked up at Layer 1 for sub-second failover).
4. Click the gear icon next to Election Settings:
	• Device Priority: Set to 100 (lower number = higher priority to become Active).
	• Check Preemptive (optional—forces FW1 to reclaim Active status automatically after a reboot/recovery).
5. Go to Device > High Availability > HA Communications:
	• Click HA1 (Control Link): Select your HA1 port, set IP to 192.168.255.1, and Netmask to 255.255.255.252.
	• Click HA2 (Data Link): Select your HA2 port, set Transport to Ethernet (for direct cable connection), and check Enable Session Synchronization.

Step 3: Configure Firewall 2 (Secondary / Passive)

Repeat the exact configuration on Firewall 2, reversing only the IP addresses and priority:
1. Setup: Check Enable HA | Group ID: 10 | Mode: Active-Passive | Peer HA1 IP: 192.168.255.1.
2. Election Settings: Set Device Priority to 200 (higher number = stays Passive).
3. HA Communications:
	• HA1: Select HA1 port, set IP to 192.168.255.2, Netmask 255.255.255.252.
	• HA2: Select HA2 port, set Transport to Ethernet, and check Enable Session Synchronization.

Step 4: Commit & Synchronize Configurations

1. Click Commit on both firewalls and wait for both commits to complete.
2. On the Dashboard of Firewall 1, check the High Availability widget:
	• Local: Should display Active (Green).
	• Peer: Should display Passive (Green).
	• Running Config: If it shows Not Synchronized, click Sync to Peer directly inside the HA widget on Firewall 1 to push your interfaces, zones, and security policies over to Firewall 2.

## High Availability (HA) Advantage

High Availability (HA) eliminates single points of failure at your security perimeter by pairing two firewalls into a single redundant unit, ensuring continuous network uptime and uninterrupted session states if a hardware, software, or link failure occurs.
As a senior network engineer, here are the core operational and architectural benefits of deploying Palo Alto HA:

1. Sub-Second Automatic Failover (Zero Business Downtime)

If the Active firewall loses power, suffers a hardware fault, or detects a cut network cable via Link Monitoring, the Passive firewall immediately takes over its exact IP and MAC addresses (using Gratuitous ARP). Failover typically completes in under one second, preventing costly network outages.

2. Stateful Session Synchronization (No Dropped Calls or VPNs)

Because the HA2 (Data Link) continuously copies active session tables, NAT translations, and IPsec VPN states from the Active unit to the Passive unit in real time, end-users experience zero interruption during a failover. Active VoIP calls, SSH sessions, database transactions, and VPN tunnels stay alive without needing to reconnect.

3. Zero-Downtime Maintenance & PAN-OS Upgrades

With an HA pair, you no longer need disruptive middle-of-the-night outage windows to patch firmware or replace hardware:
1. You upgrade the Passive firewall first and reboot it.
2. You trigger a controlled manual failover so the upgraded unit becomes Active.
3. You upgrade the former primary unit while production traffic flows seamlessly.

4. Single-Pane Configuration Management

Once HA is synchronized, you only manage security policies, NAT rules, objects, and network interfaces on the Active firewall. Every time you click Commit, PAN-OS automatically pushes the identical configuration across the HA1 (Control Link) to the Passive unit, eliminating configuration drift between appliances.

5. Automated Path & Link Failure Detection

By configuring Link Monitoring (watching physical interface states) and Path Monitoring (actively pinging upstream/downstream gateways), an HA cluster can detect upstream ISP or switch failures—not just local firewall crashes—and automatically steer traffic to a healthier physical path.
Are you evaluating Active/Passive HA for maximum stability and simplicity, or do you need to look at Active/Active HA for specific asymmetric routing environments?
