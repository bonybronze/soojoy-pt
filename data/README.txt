soojoy-pt runtime data directory.

After first start, the console stores here:
- auth.json   : console login/lock password hash (PBKDF2); deleting it resets the password and sessions
- config.json : model API keys / provider settings / whitelist
- reports/    : scan reports and task artifacts
- kali-packages.list, kali-reinstall.log : tool install state

This folder is bind-mounted to /data inside both containers.
Back it up together with docker-compose.yml and .env.