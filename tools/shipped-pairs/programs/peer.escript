#!/usr/bin/env escript
%% One TLS connection with Erlang's defaults: with a host and a port as the client, without as the server on 4433 (../measure.py).
main([Host, Port]) ->
    {ok, _} = application:ensure_all_started(ssl),
    %% The lab's certificate is its own issuer, and nothing here depends on whom it names.
    {ok, S} = ssl:connect(Host, list_to_integer(Port), [{verify, verify_none}]),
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
