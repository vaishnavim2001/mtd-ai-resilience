import time
import docker

NETWORK_NAME = "mtd-testbed_lab"
TARGET_CONTAINER = "mtd-testbed-dvwa-1"
INTERVAL = 10

IP_POOL = [
    "172.19.0.20",
    "172.19.0.21",
    "172.19.0.22",
    "172.19.0.23",
]

client = docker.from_env()

network = client.networks.get(NETWORK_NAME)
target = client.containers.get(TARGET_CONTAINER)

print("=" * 50)
print("TIME-BASED MTD CONTROLLER")
print("=" * 50)

print(f"Target: {TARGET_CONTAINER}")
print(f"Interval: {INTERVAL} seconds")
print(f"IP pool: {IP_POOL}")

current_index = 0

while True:
    try:
        new_ip = IP_POOL[current_index]

        print(f"\n[MTD] Moving target to {new_ip}")

        network.disconnect(target)

        time.sleep(1)

        network.connect(
            target,
            ipv4_address=new_ip,
            aliases=["dvwa"]
        )

        target.reload()

        networks = target.attrs["NetworkSettings"]["Networks"]
        actual_ip = networks[NETWORK_NAME]["IPAddress"]

        print(f"[MTD] Target IP is now {actual_ip}")

        current_index = (current_index + 1) % len(IP_POOL)

    except Exception as e:
        print(f"[MTD] ERROR: {e}")

    time.sleep(INTERVAL)