#/bin/bash

read -p "Running the basic linux script [Enter to continue]"

echo "------------ UNALIASING ALL ------------"
unalias -a

echo "------------ DISABELING ROOT ACCOUNT LOGIN ------------"
usermod -L root

echo "------------ DOING SYSTEM UPDATE ------------"
apt-get update
apt-get upgrade -y
apt-get full-upgrade -y
apt-get dist-upgrade -y

echo "------------ LOCKING SENSITIVE FILES ------------"
passwd -l root
chown 640:640 /etc/passwd
chown 644:644 /etc/shadow
chown 644:644 /etc/security/opasswd
chmod 640 .bash_history

# remove all scrips in bin
echo "------------ REMOVING ALL SCRIPTS IN /BIN ------------"
find /bin/ -name "*.sh" -type f -delete

# disable IRQ balance
echo "------------ DOING IRQ BALANCE ------------"
cp /etc/default/irqbalance ~/Desktop/backups/
echo > /etc/default/irqbalance
echo -e "#Configuration for the irqbalance daemon\n\n#Should irqbalance be enabled?\nENABLED=\"0\"\n#Balance the IRQs only once?\nONESHOT=\"0\"" >> /etc/default/irqbalance

echo "------------ ENABLING AUTO UPDATES ------------"
apt install -y unattended-upgrades
dpkg-reconfigure --priority=low unattended-upgrades

echo "------------ DISABLING STARTUP SCRIPTS ------------"
echo > /etc/rc.local
echo 'exit 0' >> /etc/rc.local

chmod +x linux/linux_pam.sh
chmod +x linux/linux_sysctl.sh
chmod +x linux/linux_ufw_default.sh
chmod +x linux/linux_lightdm.sh
chmod +x linux/cis/cis_script.sh

read -p "Configuring systemctl [Enter to continue]"
./linux/linux_sysctl.sh

read -p "Configuring ufw [Enter to continue]"
./linux/linux_ufw_default.sh

read -p "Configuring lightdm [Enter to continue]"
./linux/linux_lightdm.sh

read -p "Configuring PAM [Enter to continue]"
./linux/linux_pam.sh

read -p "Looking through apt to purge bad packages [Enter to continue]"
python3 linux/linux_apt_purge.py

# read -p "Looking at critical services [Enter to continue]"
# python3 linux/linux_critical_services.py

read -p "Deleting suspicious files [Enter to continue]"
python3 linux/linux_delete_suspicious.py

read -p "Running authorized admins check [Enter to continue]"
python3 linux/authorized_admins_users.py

read -p "Run the CIS script [Enter to continue]"
# ./linux/cis/cis_script.sh

read -p "Installing webmin [Enter to continue]"
curl -o webmin-setup-repo.sh https://raw.githubusercontent.com/webmin/webmin/master/webmin-setup-repo.sh
sudo sh webmin-setup-repo.sh
sudo apt-get install webmin --install-recommends
firefox https://localhost:10000 &

read -p "Running final malware checks [Enter to continue]"

echo "------------ RUNNING FINAL MALWARE CHECKS ------------"
sudo apt install -y clamav
sudo systemctl stop clamav-freshclam; sudo freshclam; sudo systemctl start clamab-freshclam
sudo clamscan -r -i /home /root /tmp /var/tmp /opt /var/www

sudo apt install -y rkhunter chkrootkit
sudo rkhunter --update; sudo rkhunter --check -sk
sudo chrootkit

sudo apt install -y lynis
sudo lynis audit system

apt-get autoremove -y -qq
apt-get autoclean -y -qq
apt-get clean -y -qq

echo "scripts are done"
