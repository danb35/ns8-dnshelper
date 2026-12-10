*** Settings ***
Library    SSHLibrary

*** Variables ***
# Never a real token: nothing here talks to a public DNS provider. Records are
# written to a throwaway PowerDNS on the test node itself, and to ns8-powerdns.
${TOKEN}    ci-not-a-real-token-0123456789
# install: the image under test on a clean node. update: the stable release from
# NethForge, upgraded to the image under test once it is configured. Set by the CI.
${SCENARIO}    install
${E2E_ZONE}    e2e.example.test
${E2E_REVERSE}    100.51.198.in-addr.arpa
${ADOPT_ZONE}    adopt.example.test
${pdns_credential}    ${EMPTY}
${powerdns_id}    ${EMPTY}
${ADMIN_USER}    admin
${ADMIN_PASSWORD}    Nethesis,1234
${UI_ZONE}    ui.example.test
${UI_REVERSE}    2.0.192.in-addr.arpa
${PDNS_IMAGE}    docker.io/powerdns/pdns-auth-49:4.9.17
${PDNS_API}    http://127.0.0.1:18081
${PDNS_KEY}    ci-ui-not-a-real-key

*** Keywords ***
Run action
    [Arguments]    ${action}    ${data}={}
    ${output}  ${rc} =    Execute Command    api-cli run module/${module_id}/${action} --data '${data}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0    ${action} failed: ${output}
    ${parsed} =    Evaluate    json.loads(r'''${output}''' or '{}')    modules=json
    RETURN    ${parsed}

Refused action
    [Arguments]    ${action}    ${data}    ${code}
    ${output}  ${stderr}  ${rc} =    Execute Command    api-cli run module/${module_id}/${action} --data '${data}'
    ...    return_rc=True    return_stderr=True
    Should Not Be Equal As Integers    ${rc}  0    ${action} was not refused
    Should Contain    ${output}${stderr}    ${code}

Run cluster action
    [Arguments]    ${action}    ${data}={}
    ${output}  ${rc} =    Execute Command    api-cli run cluster/${action} --data '${data}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0    ${action} failed: ${output}
    ${parsed} =    Evaluate    json.loads(r'''${output}''' or '{}')    modules=json
    RETURN    ${parsed}

Run powerdns action
    [Arguments]    ${action}    ${data}={}
    ${output}  ${rc} =    Execute Command    api-cli run module/${powerdns_id}/${action} --data '${data}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0    ${action} failed: ${output}
    ${parsed} =    Evaluate    json.loads(r'''${output}''' or '{}')    modules=json
    RETURN    ${parsed}

Values at
    [Documentation]    The values of the records of a name and type, sorted, as get-records reads them.
    [Arguments]    ${zone}    ${name}    ${type}
    ${out} =    Run action    get-records    {"zone":"${zone}"}
    # A comprehension sees Robot's $variables only in its first iterable
    ${found} =    Evaluate    (lambda recs, n, t: sorted(r['data'] for r in recs if r['name'] == n and r['type'] == t))($out['records'], $name, $type)
    RETURN    ${found}

Zone is adopted
    [Arguments]    ${zone}    ${credential}
    ${out} =    Run action    list-zones
    ${found} =    Evaluate    (lambda zones, q: [z['credential'] for z in zones if z['zone'] == q])($out['zones'], $zone)
    Should Be Equal    ${found}    ${{ [$credential] }}

Zone is not managed
    [Arguments]    ${zone}
    ${out} =    Run action    list-zones
    ${names} =    Evaluate    [z['zone'] for z in $out['zones']]
    Should Not Contain    ${names}    ${zone}

Health timer is
    [Arguments]    ${state}
    ${output} =    Execute Command    runagent -m ${module_id} systemctl --user is-enabled dnshelper-health.timer
    Should Be Equal    ${output}    ${state}

Create a PowerDNS zone
    [Arguments]    ${zone}
    ${rc} =    Execute Command
    ...    curl -fsS -o /dev/null -H 'X-API-Key: ${PDNS_KEY}' -X POST -d '{"name":"${zone}.","kind":"Native","nameservers":["ns1.${UI_ZONE}."],"soa_edit_api":"DEFAULT"}' ${PDNS_API}/api/v1/servers/localhost/zones
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Start a PowerDNS server with zones
    # PowerDNS on the node's loopback: real records for the write cases and the Records page.
    # It runs as a non-root user and binds port 53 inside the container: Docker
    # allows that by default, podman needs the sysctl.
    ${rc} =    Execute Command
    ...    podman run -d --name dnshelper-ui-pdns --sysctl net.ipv4.ip_unprivileged_port_start=53 -p 127.0.0.1:18081:8081 -e PDNS_AUTH_API_KEY=${PDNS_KEY} ${PDNS_IMAGE}
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    ${rc} =    Execute Command
    ...    for i in $(seq 90); do curl -fsS -o /dev/null -H 'X-API-Key: ${PDNS_KEY}' ${PDNS_API}/api/v1/servers/localhost \&\& exit 0; sleep 1; done; exit 1
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0    PowerDNS did not start
    FOR    ${zone}    IN    ${UI_ZONE}    ${UI_REVERSE}    ${E2E_ZONE}    ${E2E_REVERSE}
        Create a PowerDNS zone    ${zone}
    END

Remove the screenshot zone
    Run Keyword And Ignore Error    Run action    remove-zone    {"zone":"${UI_ZONE}"}
    Run Keyword And Ignore Error    Run action    remove-zone    {"zone":"${UI_REVERSE}"}

Login to cluster-admin
    New Page    https://${NODE_ADDR}/cluster-admin/
    Fill Text    text="Username"    ${ADMIN_USER}
    Click    button >> text="Continue"
    Fill Text    text="Password"    ${ADMIN_PASSWORD}
    Click    button >> text="Log in"
    Wait For Elements State    css=#main-content    visible    timeout=10s

Open page
    [Arguments]    ${page}    ${heading}    ${shot}
    Go To    https://${NODE_ADDR}/cluster-admin/#/apps/${module_id}?page=${page}
    Wait For Elements State    iframe >>> h2 >> text="${heading}"    visible    timeout=30s
    Sleep    5s
    Take Screenshot    filename=${OUTPUT DIR}/browser/screenshot/${shot}.png

Close the open dialog
    # Cancel rather than Escape: Escape only reaches a dialog that holds the focus
    Click    iframe >>> .bx--modal.is-visible >> button >> text="Cancel"
    Wait For Elements State    iframe >>> .bx--modal.is-visible    hidden    timeout=10s

Open a dialog
    [Arguments]    ${text}    ${shot}
    Wait For Elements State    iframe >>> text=${text}    visible    timeout=30s
    Sleep    2s
    Take Screenshot    filename=${OUTPUT DIR}/browser/screenshot/${shot}.png

*** Test Cases ***
Check if dnshelper is installed correctly
    IF    '${SCENARIO}' == 'update'
        # NethForge is present but disabled: once enabled, NS8 picks dnshelper's stable release
        Run cluster action    alter-repository    {"name":"nethforge","status":true}
        ${output}  ${rc} =    Execute Command    add-module dnshelper 1
        ...    return_rc=True
    ELSE
        ${output}  ${rc} =    Execute Command    add-module ${IMAGE_URL} 1
        ...    return_rc=True
    END
    Should Be Equal As Integers    ${rc}  0
    &{output} =    Evaluate    ${output}
    Set Suite Variable    ${module_id}    ${output.module_id}

Check if dnshelper can be configured
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/configure-module --data '{}'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Check if providers are listed
    ${output}  ${rc} =    Execute Command    api-cli run module/${module_id}/list-providers --data '{}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0
    Should Contain    ${output}    cloudflare

Check if a credential and a zone can be added
    ${output}  ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/add-credential --data '{"name":"CI","provider":"cloudflare","fields":{"api_token":"${TOKEN}"}}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0
    ${result} =    Evaluate    json.loads('''${output}''')    modules=json
    Set Suite Variable    ${credential_id}    ${result}[id]
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/add-zone --data '{"zone":"ci.example.test","credential":"${credential_id}"}'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Check if the zone is found by a host name inside it
    ${output}  ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/has-zone --data '{"name":"mail.ci.example.test"}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0
    ${result} =    Evaluate    json.loads('''${output}''')    modules=json
    Should Be Equal    ${result}[zone]    ci.example.test

Check if the configuration survives the update to the image under test
    Skip If    '${SCENARIO}' != 'update'    scenario is ${SCENARIO}, nothing to update
    Run action    set-policy    {"rules":[{"caller":"module/mail1","zone":"ci.example.test","access":"write","names":["_domainkey","*._domainkey"],"types":["TXT"]}]}
    Run action    configure-module    {"snapshot_max_count":20,"snapshot_max_age_days":30}
    ${config} =    Run action    get-configuration
    ${policy} =    Run action    get-policy
    # Not "force": with it, ns8-core runs "podman pull" on the extra images even when there are
    # none (dnshelper has none), and podman fails for want of an argument. Without it, core
    # pulls with podman-pull-missing, as an update from the Software center does.
    ${output}  ${stderr}  ${rc} =    Execute Command
    ...    api-cli run update-module --data '{"module_url":"${IMAGE_URL}","instances":["${module_id}"]}'
    ...    return_rc=True  return_stderr=True
    Should Be Equal As Integers    ${rc}  0    update-module failed: ${output} ${stderr}
    ${running} =    Execute Command    redis-cli hget module/${module_id}/environment IMAGE_URL
    Should Be Equal    ${running}    ${IMAGE_URL}
    ${after} =    Run action    get-configuration
    # fields added by the new release are allowed; nothing that was there may change
    FOR    ${list}    IN    credentials    zones
        ${before_items} =    Evaluate    $config[$list]
        ${after_items} =    Evaluate    [{k: a[k] for k in b} for a, b in zip($after[$list], $config[$list])]
        Should Be Equal    ${after_items}    ${before_items}    ${list} changed in the update
    END
    ${kept} =    Evaluate    (lambda a, b: {k: a.get(k) for k in b})($after['settings'], $config['settings'])
    Should Be Equal    ${kept}    ${config}[settings]
    ${after} =    Run action    get-policy
    Should Be Equal    ${after}    ${policy}
    ${output} =    Execute Command    stat -c %a /home/${module_id}/.config/state/credentials/${credential_id}.json
    Should Be Equal    ${output}    600
    # the update hooks grant the new release's role actions
    ${output} =    Execute Command    redis-cli SMEMBERS module/${module_id}/roles/dnsreader
    FOR    ${action}    IN    has-zone    list-zones    get-records    get-zone-health    watch-records
        Should Contain    ${output}    ${action}
    END
    ${rc} =    Execute Command    api-cli run module/${module_id}/has-zone --data '{"name":"mail.ci.example.test"}'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Check if the configuration reads back without secrets
    ${output}  ${rc} =    Execute Command    api-cli run module/${module_id}/get-configuration --data '{}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0
    Should Not Contain    ${output}    ${TOKEN}
    ${config} =    Evaluate    json.loads('''${output}''')    modules=json
    Should Be Equal    ${config}[zones][0][zone]    ci.example.test

Check if the credential file is private
    ${output} =    Execute Command    stat -c %a /home/${module_id}/.config/state/credentials/${credential_id}.json
    Should Be Equal    ${output}    600

Check if a credential in use cannot be removed
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/remove-credential --data '{"id":"${credential_id}"}'
    ...    return_rc=True  return_stdout=False  return_stderr=False
    Should Not Be Equal As Integers    ${rc}  0

Check if the zone and credential can be removed
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/remove-zone --data '{"zone":"ci.example.test"}'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/remove-credential --data '{"id":"${credential_id}"}'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Check if the service provider is registered
    ${output}  ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/list-service-providers --data '{"service":"dnshelper"}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0
    Should Contain    ${output}    ${module_id}

Check if the policy can be set and read back
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/set-policy --data '{"rules":[{"caller":"module/mail1","zone":"ci.example.test","access":"write","names":["_domainkey","*._domainkey"],"types":["TXT"]}]}'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    ${output}  ${rc} =    Execute Command    api-cli run module/${module_id}/get-policy --data '{}'
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0
    ${policy} =    Evaluate    json.loads('''${output}''')    modules=json
    Should Be Equal    ${policy}[rules][0][caller]    module/mail1

Check if an invalid policy is rejected
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/set-policy --data '{"rules":[{"caller":"module/mail1","zone":"ci.example.test","access":"write","names":["a b"]}]}'
    ...    return_rc=True  return_stdout=False  return_stderr=False
    Should Not Be Equal As Integers    ${rc}  0

Check if the policy file is private
    ${output} =    Execute Command    stat -c %a /home/${module_id}/.config/state/policy.json
    Should Be Equal    ${output}    600

Check if the dnszoneadmin role is granted
    ${output} =    Execute Command    redis-cli SMEMBERS module/${module_id}/roles/dnszoneadmin
    FOR    ${action}    IN    add-credential    remove-credential    add-zone    remove-zone    validate-zone    list-provider-zones    append-records    get-records
        Should Contain    ${output}    ${action}
    END
    Should Not Contain    ${output}    take-over-credential
    Should Not Contain    ${output}    set-policy

Check if the delegates can be set and read back
    Run action    configure-module    {"delegates":["module/DNSapi1","dnsapi1"]}
    ${config} =    Run action    get-configuration
    Should Be Equal    ${config}[settings][delegates]    ${{["dnsapi1"]}}
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/configure-module --data '{"delegates":["bad id!"]}'
    ...    return_rc=True  return_stdout=False  return_stderr=False
    Should Not Be Equal As Integers    ${rc}  0
    Run action    configure-module    {"delegates":[]}

Check if a credential that is not delegated cannot be taken over
    ${result} =    Run action    add-credential    {"name":"CI take over","provider":"cloudflare","fields":{"api_token":"${TOKEN}"}}
    ${rc} =    Execute Command
    ...    api-cli run module/${module_id}/take-over-credential --data '{"id":"${result}[id]"}'
    ...    return_rc=True  return_stdout=False  return_stderr=False
    Should Not Be Equal As Integers    ${rc}  0
    Run action    remove-credential    {"id":"${result}[id]"}

Check if the state to back up is complete
    ${rc} =    Execute Command    runagent -m ${module_id} module-dump-state
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    FOR    ${path}    IN    zones.json    policy.json    credentials    settings.json    snapshots    owners
        ${rc} =    Execute Command    test -e /home/${module_id}/.config/state/${path}
        ...    return_rc=True  return_stdout=False
        Should Be Equal As Integers    ${rc}  0
    END

Check if records can be written to a real DNS server
    Start a PowerDNS server with zones
    ${cred} =    Run action    add-credential
    ...    {"name":"PowerDNS (CI)","provider":"powerdns","fields":{"api_url":"${PDNS_API}","api_key":"${PDNS_KEY}"}}
    Set Suite Variable    ${pdns_credential}    ${cred}[id]
    ${out} =    Run action    validate-zone    {"zone":"${E2E_ZONE}","credential":"${pdns_credential}","write_test":true}
    Should Be True    ${out}[valid]
    Run action    add-zone    {"zone":"${E2E_ZONE}","credential":"${pdns_credential}"}
    Run action    add-zone    {"zone":"${E2E_REVERSE}","credential":"${pdns_credential}"}
    # a DKIM key longer than one 255-byte TXT string, and an SRV record with zero priority and weight
    ${dkim} =    Evaluate    'v=DKIM1; k=rsa; p=' + 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A' * 12
    Set Suite Variable    ${dkim}
    Run action    append-records    {"zone":"${E2E_ZONE}","records":[{"name":"www","type":"A","data":"198.51.100.5"},{"name":"mail","type":"A","data":"198.51.100.25"},{"name":"@","type":"MX","data":"10 mail.${E2E_ZONE}."},{"name":"_autodiscover._tcp","type":"SRV","data":"0 0 443 mail.${E2E_ZONE}."},{"name":"s1._domainkey","type":"TXT","data":"${dkim}"}]}
    ${found} =    Values at    ${E2E_ZONE}    s1._domainkey    TXT
    Should Be Equal    ${found}    ${{ [$dkim] }}
    ${found} =    Values at    ${E2E_ZONE}    _autodiscover._tcp    SRV
    Should Match Regexp    ${found}[0]    ^0 0 443 mail\\.
    ${found} =    Values at    ${E2E_ZONE}    @    MX
    Should Match Regexp    ${found}[0]    ^10 mail\\.

Check if set-records merges or replaces a record set
    Run action    append-records    {"zone":"${E2E_ZONE}","records":[{"name":"multi","type":"TXT","data":"one"}]}
    Run action    set-records    {"zone":"${E2E_ZONE}","records":[{"name":"multi","type":"TXT","data":"two"}]}
    ${found} =    Values at    ${E2E_ZONE}    multi    TXT
    Should Be Equal    ${found}    ${{ ['one', 'two'] }}
    Run action    set-records    {"zone":"${E2E_ZONE}","mode":"rrset","records":[{"name":"multi","type":"TXT","data":"three"}]}
    ${found} =    Values at    ${E2E_ZONE}    multi    TXT
    Should Be Equal    ${found}    ${{ ['three'] }}
    Run action    delete-records    {"zone":"${E2E_ZONE}","records":[{"name":"multi","type":"TXT"}]}
    ${found} =    Values at    ${E2E_ZONE}    multi    TXT
    Should Be Empty    ${found}

Check if the safety rails refuse unsafe changes
    Refused action    append-records    {"zone":"${E2E_ZONE}","records":[{"name":"www","type":"CNAME","data":"web.example.net."}]}    conflict
    Refused action    append-records    {"zone":"${E2E_ZONE}","records":[{"name":"@","type":"NS","data":"ns9.example.net."}]}    forbidden
    Refused action    apply-changes    {"zone":"${E2E_ZONE}","remove":[{"name":"gone","type":"A","data":"198.51.100.99"}],"add":[{"name":"gone","type":"A","data":"198.51.100.98"}]}    stale
    ${found} =    Values at    ${E2E_ZONE}    gone    A
    Should Be Empty    ${found}

Check if apply-changes swaps a record type in one change
    ${out} =    Run action    apply-changes    {"zone":"${E2E_ZONE}","dry_run":true,"remove":[{"name":"www","type":"A","data":"198.51.100.5"}],"add":[{"name":"www","type":"CNAME","data":"mail.${E2E_ZONE}."}]}
    Should Be True    ${out}[dry_run]
    ${found} =    Values at    ${E2E_ZONE}    www    A
    Should Be Equal    ${found}    ${{ ['198.51.100.5'] }}
    Run action    apply-changes    {"zone":"${E2E_ZONE}","remove":[{"name":"www","type":"A","data":"198.51.100.5"}],"add":[{"name":"www","type":"CNAME","data":"mail.${E2E_ZONE}."}]}
    ${found} =    Values at    ${E2E_ZONE}    www    A
    Should Be Empty    ${found}
    ${found} =    Values at    ${E2E_ZONE}    www    CNAME
    Should Be Equal    ${found}    ${{ ['mail.${E2E_ZONE}.'] }}

Check if writes are kept as snapshots that can be compared
    ${out} =    Run action    list-snapshots    {"zone":"${E2E_ZONE}"}
    ${count} =    Get Length    ${out}[snapshots]
    Should Be True    ${count} >= 3
    ${oldest} =    Evaluate    min(s['id'] for s in $out['snapshots'])
    ${diff} =    Run action    diff-snapshot    {"zone":"${E2E_ZONE}","id":"${oldest}"}
    ${names} =    Evaluate    sorted({e['record']['name'] for e in $diff['remove']})
    Should Contain    ${names}    s1._domainkey
    ${state} =    Execute Command    stat -c %a /home/${module_id}/.config/state/snapshots/${E2E_ZONE}/${oldest}.json
    Should Be Equal    ${state}    600

Check if the zone can be exported and imported
    ${out} =    Run action    export-zone    {"zone":"${E2E_ZONE}"}
    Should Contain    ${out}[text]    $ORIGIN ${E2E_ZONE}.
    Should Contain    ${out}[text]    "v=DKIM1; k=rsa; p=
    ${out} =    Run action    import-zone    {"zone":"${E2E_ZONE}","mode":"add","text":"$ORIGIN ${E2E_ZONE}.\\n$TTL 300\\nmail IN A 198.51.100.25\\nftp IN A 198.51.100.21\\n"}
    ${added} =    Evaluate    [(r['name'], r['data']) for r in $out['add']]
    Should Be Equal    ${added}    ${{ [('ftp', '198.51.100.21')] }}
    Should Be Empty    ${out}[remove]

Check if the reverse DNS audit finds a missing PTR record
    ${out} =    Run action    audit-ptr    {"zone":"${E2E_REVERSE}"}
    ${missing} =    Evaluate    sorted(f['address'] for f in $out['findings'] if f['status'] == 'missing')
    Should Be Equal    ${missing}    ${{ ['198.51.100.25'] }}

Check if automatic PTR records follow address changes
    Run action    configure-module    {"auto_ptr":["${E2E_ZONE}"]}
    ${out} =    Run action    append-records    {"zone":"${E2E_ZONE}","records":[{"name":"host1","type":"A","data":"198.51.100.10"}]}
    Should Be Equal    ${out}[ptr][changed][0][zone]    ${E2E_REVERSE}
    ${found} =    Values at    ${E2E_REVERSE}    10    PTR
    Should Be Equal    ${found}    ${{ ['host1.${E2E_ZONE}.'] }}
    # an edit of the address moves the PTR record
    Run action    apply-changes    {"zone":"${E2E_ZONE}","remove":[{"name":"host1","type":"A","data":"198.51.100.10"}],"add":[{"name":"host1","type":"A","data":"198.51.100.11"}]}
    ${found} =    Values at    ${E2E_REVERSE}    10    PTR
    Should Be Empty    ${found}
    ${found} =    Values at    ${E2E_REVERSE}    11    PTR
    Should Be Equal    ${found}    ${{ ['host1.${E2E_ZONE}.'] }}
    Run action    delete-records    {"zone":"${E2E_ZONE}","records":[{"name":"host1","type":"A"}]}
    ${found} =    Values at    ${E2E_REVERSE}    11    PTR
    Should Be Empty    ${found}
    Run action    configure-module    {"auto_ptr":[]}

Check if health checks run on the timer's schedule
    Health timer is    disabled
    Run action    configure-module    {"health":{"interval":5,"threshold":1,"zones":["${E2E_ZONE}"]}}
    Health timer is    enabled
    Run action    watch-records    {"zone":"${E2E_ZONE}","records":[{"name":"@","type":"MX"}]}
    ${rc} =    Execute Command    runagent -m ${module_id} health-check --now
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    ${out} =    Run action    get-zone-health    {"zone":"${E2E_ZONE}"}
    ${zone} =    Set Variable    ${out}[zones][0]
    Should Be True    ${zone}[enabled]
    ${watched} =    Evaluate    [(r['name'], r['type']) for r in $zone['records']]
    Should Contain    ${watched}    ${{ ('@', 'MX') }}
    # .test is never delegated: the zone fails, unless the VM cannot reach the root servers
    IF    '${out}[node_dns]' == 'unreachable'
        Should Be Equal    ${zone}[status]    unknown
    ELSE
        Should Be Equal    ${zone}[status]    failed
        Should Be Equal    ${zone}[checks][delegation][status]    failed
    END
    ${has} =    Run action    has-zone    {"name":"mail.${E2E_ZONE}"}
    Should Be Equal    ${has}[health]    ${zone}[status]
    Run action    unwatch-records    {"zone":"${E2E_ZONE}","records":[{"name":"@","type":"MX"}]}
    Run action    configure-module    {"health":{"interval":10,"threshold":3,"zones":[]}}
    Health timer is    disabled

Check if the test zones can be removed
    Run action    remove-zone    {"zone":"${E2E_ZONE}"}
    Run action    remove-zone    {"zone":"${E2E_REVERSE}"}
    ${rc} =    Execute Command    test -e /home/${module_id}/.config/state/snapshots/${E2E_ZONE}
    ...    return_rc=True  return_stdout=False
    Should Not Be Equal As Integers    ${rc}  0

Check if ns8-powerdns zones are adopted
    # The stable ns8-powerdns from NethForge: its zones become dnshelper's without copying the key
    Run cluster action    alter-repository    {"name":"nethforge","status":true}
    ${output}  ${rc} =    Execute Command    add-module powerdns 1
    ...    return_rc=True
    Should Be Equal As Integers    ${rc}  0    ${output}
    &{output} =    Evaluate    ${output}
    Set Suite Variable    ${powerdns_id}    ${output.module_id}
    Run powerdns action    configure-module
    ...    {"role":"primary","ns_name":"ns1.${ADOPT_ZONE}","hostmaster":"hostmaster@${ADOPT_ZONE}","listen_addresses":[]}
    Run powerdns action    add-zone    {"zone":"${ADOPT_ZONE}"}
    Wait Until Keyword Succeeds    3 min    10 sec    Zone is adopted    ${ADOPT_ZONE}    ${powerdns_id}
    ${config} =    Run action    get-configuration
    ${cred} =    Evaluate    (lambda creds, q: [c for c in creds if c['id'] == q][0])($config['credentials'], $powerdns_id)
    Should Be Equal    ${cred}[managed_by]    module/${powerdns_id}
    Should Contain    ${cred}[secrets_set]    api_key
    Refused action    update-credential    {"id":"${powerdns_id}","name":"x"}    managed_credential

Check if the PowerDNS key is never kept in clear in task records
    # get-provider-config answers sealed: the key must be in no task's input or output in Redis.
    # The key is read and compared on the node, never printed.
    ${rc} =    Execute Command
    ...    key=$(python3 -c 'import json; print(json.load(open("/home/${module_id}/.config/state/credentials/${powerdns_id}.json"))["fields"]["api_key"])') && test -n "$key" && test "$(redis-cli --scan --pattern 'task/*' | wc -l)" -gt 0 && ! redis-cli --scan --pattern 'task/*' | while read -r k; do [ "$(redis-cli type "$k")" = string ] && redis-cli get "$k"; done | grep -qF "$key"
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Check if records written to an adopted zone reach ns8-powerdns
    Run action    append-records    {"zone":"${ADOPT_ZONE}","records":[{"name":"api","type":"A","data":"198.51.100.2"}]}
    ${out} =    Run powerdns action    get-records    {"zone":"${ADOPT_ZONE}"}
    Should Be True    ${out}[managed_by_dnshelper]
    ${found} =    Evaluate    [r['data'] for r in $out['records'] if r['type'] == 'A' and r['name'].split('.')[0] == 'api']
    Should Be Equal    ${found}    ${{ ['198.51.100.2'] }}

Check if adopted zones go when ns8-powerdns is removed
    ${rc} =    Execute Command    remove-module --no-preserve ${powerdns_id}
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    Wait Until Keyword Succeeds    3 min    10 sec    Zone is not managed    ${ADOPT_ZONE}
    ${config} =    Run action    get-configuration
    ${ids} =    Evaluate    [c['id'] for c in $config['credentials']]
    Should Not Contain    ${ids}    ${powerdns_id}

Take screenshots of the pages
    [Tags]    ui
    Run action    add-zone    {"zone":"${UI_ZONE}","credential":"${pdns_credential}"}
    Run action    add-zone    {"zone":"${UI_REVERSE}","credential":"${pdns_credential}"}
    Run action    create-snapshot    {"zone":"${UI_ZONE}","label":"Before the mail setup"}
    Run action    append-records    {"zone":"${UI_ZONE}","records":[{"name":"www","type":"A","data":"192.0.2.10"},{"name":"mail","type":"A","data":"192.0.2.25"},{"name":"@","type":"MX","data":"10 mail.${UI_ZONE}."},{"name":"@","type":"TXT","data":"v=spf1 mx -all"},{"name":"_dmarc","type":"TXT","data":"v=DMARC1; p=quarantine"},{"name":"_autodiscover._tcp","type":"SRV","data":"0 0 443 mail.${UI_ZONE}."}]}
    Run action    apply-changes    {"zone":"${UI_ZONE}","remove":[{"name":"www","type":"A","data":"192.0.2.10"}],"add":[{"name":"www","type":"CNAME","data":"web.example.net."}]}
    # the MX as if the mail module had written it, for the "by mail1" tag and warning
    ${rc} =    Execute Command
    ...    runagent -m ${module_id} env AGENT_TASK_USER=module/mail1 python3 -c 'import os, sys; sys.path.insert(0, os.environ["AGENT_INSTALL_DIR"] + "/pypkg"); import dnshelper_lib as l; l.record_owners("${UI_ZONE}", {"add": [{"name": "@", "type": "MX", "data": "10 mail.${UI_ZONE}."}], "remove": []})'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    # and the DMARC record as if written by a module that was removed since
    ${rc} =    Execute Command
    ...    runagent -m ${module_id} env AGENT_TASK_USER=module/old1 python3 -c 'import os, sys; sys.path.insert(0, os.environ["AGENT_INSTALL_DIR"] + "/pypkg"); import dnshelper_lib as l; l.record_owners("${UI_ZONE}", {"add": [{"name": "_dmarc", "type": "TXT", "data": "v=DMARC1; p=quarantine"}], "remove": []}); l.forget_module("old1")'
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0
    ${owners} =    Run action    list-owners    {"zone":"${UI_ZONE}"}
    Should Be Equal    ${owners}[owners][0][callers][0]    module/mail1
    Import Library    Browser
    New Browser    chromium    headless=True
    New Context    ignoreHTTPSErrors=True    viewport={'width': 1440, 'height': 900}
    Login to cluster-admin
    Open page    status    Status    1._Status
    Open page    zones    Zones    2._Zones
    Open page    records&zone=${UI_ZONE}    Records    3._Records
    # the view: only TXT records, names in full
    Click    iframe >>> button.type-chip >> text="TXT"
    Click    iframe >>> .names-check label
    Sleep    1s
    Take Screenshot    filename=${OUTPUT DIR}/browser/screenshot/3b._Records_filtered.png
    Click    iframe >>> button >> text="All types"
    Click    iframe >>> .names-check label
    # the MX row: its value is the only one starting "10 mail."
    Click    iframe >>> tr:has-text("10 mail.${UI_ZONE}.") >> css=.bx--overflow-menu
    Click    iframe >>> .bx--overflow-menu-options--open >> text="Edit"
    Open a dialog    "Edit a record of ${UI_ZONE}"    4._Edit_an_MX_record
    Keyboard Key    press    Escape
    # the test zone's name server does not resolve: the dialog shows that
    Click    iframe >>> tr:has-text("10 mail.${UI_ZONE}.") >> css=.bx--overflow-menu
    Click    iframe >>> .bx--overflow-menu-options--open >> text="Check propagation"
    Open a dialog    "At the DNS host:"    4c._Check_propagation
    Click    iframe >>> .bx--modal.is-visible >> button >> text="Close"
    Wait For Elements State    iframe >>> .bx--modal.is-visible    hidden    timeout=10s
    # an A record whose reverse zone is managed too: the PTR is offered
    Click    iframe >>> button >> text="Add record"
    Fill Text    iframe >>> .bx--modal.is-visible input[placeholder="www"]    web2
    Fill Text    iframe >>> .bx--modal.is-visible input[placeholder="192.0.2.10"]    192.0.2.30
    Open a dialog    "Also set the PTR record 30 in ${UI_REVERSE} to web2.${UI_ZONE}."    4b._Add_with_a_PTR_record
    Close the open dialog
    # bulk: a new TTL for every record on the page, collected as pending changes
    Click    iframe >>> button >> text="Select all on this page"
    Click    iframe >>> button >> text="Set TTL"
    Fill Text    iframe >>> input[placeholder="300"]    300
    Click    iframe >>> .bx--modal.is-visible >> button >> text="Add to pending changes"
    Wait For Elements State    iframe >>> text="Review and apply"    visible    timeout=30s
    Sleep    2s
    Take Screenshot    filename=${OUTPUT DIR}/browser/screenshot/5._Pending_changes.png
    Click    iframe >>> button >> text="Review and apply"
    Open a dialog    "Review the changes to ${UI_ZONE}"    6._Review_and_apply
    Close the open dialog
    Click    iframe >>> button >> text="Discard all"
    Click    iframe >>> button >> text="Find and replace"
    Fill Text    iframe >>> input[placeholder="old.example.net."]    mail.${UI_ZONE}.
    Fill Text    iframe >>> input[placeholder="new.example.net."]    mx.${UI_ZONE}.
    Open a dialog    "2 records match"    7._Find_and_replace
    Close the open dialog
    # import: www is in the zone already, ftp is new, the SOA is left out
    Click    iframe >>> button >> text="Import"
    Fill Text    iframe >>> .bx--modal.is-visible textarea    $ORIGIN ${UI_ZONE}.\n$TTL 300\n@ IN SOA ns1 hostmaster 1 2 3 4 5\nwww IN CNAME web.example.net.\nftp IN CNAME www\n
    Click    iframe >>> .bx--modal.is-visible >> button >> text="Preview"
    Open a dialog    "2 records read: 1 to add, 0 to remove"    8._Import_a_zone_file
    Close the open dialog
    Click    iframe >>> button >> text="Snapshots"
    Open a dialog    "Snapshots of ${UI_ZONE}"    9._Snapshots
    # the oldest snapshot, taken by hand before the records were added
    Click    iframe >>> button >> text="Compare and revert" >> nth=-1
    Open a dialog    "Remove from the zone"    10._Compare_with_a_snapshot
    Keyboard Key    press    Escape
    Open page    access    Access    11._Access
    Open page    settings    Settings    12._Settings
    Open page    about    About    13._About
    Close Browser
    [Teardown]    Remove the screenshot zone

Check if dnshelper is removed correctly
    Run Keyword And Ignore Error    Run action    remove-credential    {"id":"${pdns_credential}"}
    Execute Command    podman rm -f dnshelper-ui-pdns
    ${rc} =    Execute Command    remove-module --no-preserve ${module_id}
    ...    return_rc=True  return_stdout=False
    Should Be Equal As Integers    ${rc}  0

Check if nothing of dnshelper is left behind
    ${rc} =    Execute Command    test -e /home/${module_id}
    ...    return_rc=True  return_stdout=False
    Should Not Be Equal As Integers    ${rc}  0    the home directory is left
    ${rc} =    Execute Command    id ${module_id}
    ...    return_rc=True  return_stdout=False  return_stderr=False
    Should Not Be Equal As Integers    ${rc}  0    the user is left
    ${output} =    Execute Command    redis-cli --scan --pattern 'module/${module_id}/*'
    Should Be Empty    ${output}    Redis keys are left
