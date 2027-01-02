#!/usr/bin/env escript
%% One TLS connection with Erlang's defaults: with a host and a port as the client, without as the server on 4433 (../measure.py).
%% With LAB_CA, the file of an authority, the client checks the certificate and the name lab.example (../certificates.py).
main([Host, Port]) ->
    {ok, _} = application:ensure_all_started(ssl),
    %% Without one the lab's certificate is its own issuer, and nothing here depends on whom it names.
    Check = case os:getenv("LAB_CA") of
        false -> [{verify, verify_none}];
        File -> [{verify, verify_peer}, {cacertfile, File}, {server_name_indication, "lab.example"}]
    end,
    {ok, S} = ssl:connect(Host, list_to_integer(Port), Check),
    ssl:close(S);
main([]) ->
    {ok, _} = application:ensure_all_started(ssl),
    {ok, Door} = ssl:listen(4433, [{certfile, "/lab/tls.crt"}, {keyfile, "/lab/tls.key"}, {reuseaddr, true}]),
    serve(Door).

serve(Door) ->
    {ok, T} = ssl:transport_accept(Door),
    case ssl:handshake(T) of
        {ok, S} -> ssl:close(S);
        _ -> ok
    end,
    serve(Door).
