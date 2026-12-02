
git clone https://github.com/ansible-lockdown/UBUNTU24-CIS.git

cd UBUNTU24-CIS
ansible-galaxy collection install -r UBUNTU24-CIS/collections/requirements.yml
ansible-playbook -i inventory site.yml -e hosts=ubuntu24_servers
