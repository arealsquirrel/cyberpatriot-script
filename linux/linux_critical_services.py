
import subprocess

def get_running_services():
    """
    Executes systemctl to fetch all active, running services
    and returns them as a list of dictionaries.
    """
    # Arguments to list active running services with no extra headers/pagers
    args = [
        "systemctl", 
        "list-units", 
        "--type=service",
        "--state=running", 
        "--plain", 
        "--no-legend", 
        "--no-page"
    ]
    
    try:
        # Run the command and capture the string output
        output = subprocess.check_output(args, text=True)
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"Error executing systemctl: {e}")
        return []

    services = []
    
    # Process line by line
    for line in output.strip().split('\n'):
        if not line.strip():
            continue
        parts = line.split(maxsplit=4)
        
        if len(parts) >= 4:
            service_info = {
                "unit": parts[0],
                "load": parts[1],
                "active": parts[2],
                "sub": parts[3],
                "description": parts[4] if len(parts) > 4 else ""
            }
            services.append(service_info)
            
    return services

if __name__ == "__main__":
    print("------------- PURGING SYSTEMCTL -------------")
    critical_services = []
    with open("script.conf", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("critical_services"):
                critical_services = line.split("=")[1].strip().split(",")
                critical_services = [service.strip() for service in critical_services]
                print(f"Critical services: {critical_services}")
                break

    if len(critical_services) == 0:
        print("No critical services found in script.conf")
        exit(1)

    # read the file systemctl_services.txt to get the list of services to disable
    with open("linux/templates/systemctl_blacklist", "r", encoding="utf-8") as f:
        for line in f:
            service = line.strip()
            if service not in critical_services:
                print(" ------------- PURGING SERVICE: " + service)
                subprocess.run(['systemctl', 'disable', '--now', service])

    if "vsftpd" in critical_services and input('delete vsftpd? (y/n): ').lower() == 'y':
        subprocess.run(["bash", "linux/service_scripts/linux_vsftpd.sh"]) 
    else: subprocess.run(["apt", "purge", "vsftpd"])

    if "ssh" in critical_services or "sshd" in critical_services:
        subprocess.run(["bash", "linux/service_scripts/linux_ssh.sh"])
    elif input("delete openssh-server? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "openssh-server"])

    if "cups" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_cups.sh"])
    elif input("delete cups? (y/n): ").lower() == 'y': 
        subprocess.run(["apt", "purge", "cups"])

    if "dns" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_dns.sh"])
    elif input("delete dns? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "bind9"])

    if "apache" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_apache.sh"])
    elif input("delete apache? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "apache2"])

    if "http" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_http.sh"])
    elif input("delete http? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "apache2"])

    if "mysql" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_mysql.sh"])
    elif input("delete mysql? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "mysql-server"])

    if "samba" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_samba.sh"])
    elif input("delete samba? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "samba"])

    if "smtp" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_smtp.sh"])
    elif input("delete smtp? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "postfix"])

    if "telnet" in critical_services: 
        subprocess.run(["bash", "linux/service_scripts/linux_telnet.sh"])
    elif input("delete telnet? (y/n): ").lower() == 'y':
        subprocess.run(["apt", "purge", "telnetd"])

