# Demonstration script (15 minutes)

1. **Problem (2 min).** The same `$ne` is a normal filter and a login bypass.
2. **Without protection (2 min).** Start with `$env:GUARD = "off"` and `npm start`, then:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:3044/api/login -ContentType "application/json" -Body '{"username":"admin","password":{"$ne":""}}'
```

   The demo logs you in as `admin`.
3. **With protection (3 min).** Stop the server, `$env:GUARD = "block"`, `npm start`,
   repeat the command: 403 with rule R001.
4. **Dashboard (4 min).** In "Try a request" run: *Login with $ne*, *Filter with
   $ne (legitimate)*, *Search with operator as text*, *Filter on a hidden field*.
   Point at the payload-only column: it cannot tell the first two apart.
5. **Evidence (3 min).** Detection, robustness, latency and Spark sections.
6. **Limits (1 min).** Synthetic context; rules and generator share the contract;
   the validation-chosen hybrid lets a search-category `$ne` through
   (see the report). Try it: `{"q":"watch","category":{"$ne":"sports"}}` on search.
