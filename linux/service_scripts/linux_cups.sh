
sudo apt install cups -y
sudo systemctl enable cups

ufw allow ipp 
ufw allow printer 
ufw allow cups
