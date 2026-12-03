#!/usr/bin/env escript
%% A TLS 1.3 server made with Erlang/OTP 29's ssl, for the page's TLS code to reach (checklist row 4.4g.15).
%%
%% Usage: escript tools/tls/erlang_keylog_server.escript PORT KEYLOG CERTFILE KEYFILE
%%
%% It listens on 127.0.0.1:PORT, accepts the three hybrids of RFC 10024 (x25519mlkem768, secp256r1mlkem768 and
%% secp384r1mlkem1024 in Erlang's names) and authenticates with the ML-DSA-65 certificate and key it is given (a
%% self-signed test certificate the CI job makes with OpenSSL for the run). With keep_secrets set to {keylog, Fun},
%% Erlang calls Fun with each set of secrets as it derives them, the handshake traffic secrets among them as soon as
%% it has the ClientHello; this writes them to KEYLOG in the NSS key log format, the hex of the client random and of
%% the secret in lower case, as the other servers write them. src/lib/tls/opensslKeylog.test.ts, run with
%% TLS_INTEROP_PORT, TLS_KEYLOG and TLS_PEER=Erlang, sends it a ClientHello for each hybrid and compares the
%% handshake traffic secrets it computes from the ServerHello with the ones Erlang logs. src/lib/tls/serverFlight.test.ts
%% goes on to finish the handshake and sends one line of application data, which this echoes back after "Erlang heard: ",
%% so that both application traffic keys are used as Erlang derived them. It prints its OTP and ssl versions and
%% "listening" once it accepts connections, and serves until it is stopped.

main([Port, KeyLog, CertFile, KeyFile]) ->
    {ok, _} = application:ensure_all_started(ssl),
    Log = fun(#{items := Items}) ->
                  Lines = [lower_hex(lists:flatten(Item)) ++ "\n" || Item <- Items],
                  ok = file:write_file(KeyLog, Lines, [append])
          end,
    {ok, Listen} = ssl:listen(list_to_integer(Port),
                              [{ip, {127, 0, 0, 1}}, {reuseaddr, true}, {active, false}, {mode, binary},
                               {versions, ['tlsv1.3']},
                               {supported_groups, [x25519mlkem768, secp256r1mlkem768, secp384r1mlkem1024]},
                               {signature_algs, [mldsa65, mldsa44, mldsa87]},
                               {certfile, CertFile}, {keyfile, KeyFile},
                               {keep_secrets, {keylog, Log}}]),
    {ok, Ssl} = application:get_key(ssl, vsn),
    io:format("Erlang/OTP ~s, ssl ~s, listening~n", [erlang:system_info(otp_release), Ssl]),
    accept(Listen);
main(_) ->
    io:format("usage: erlang_keylog_server.escript PORT KEYLOG CERTFILE KEYFILE~n"),
    halt(2).

%% Each connection in its own process: opensslKeylog.test.ts reads the ServerHello and closes, so that handshake never
%% completes, and its failure must not stop the server. A handshake that completes gets its first line echoed.
accept(Listen) ->
    {ok, Transport} = ssl:transport_accept(Listen),
    spawn(fun() -> serve(Transport) end),
    accept(Listen).

serve(Transport) ->
    case ssl:handshake(Transport, 10000) of
        {ok, Socket} ->
            case ssl:recv(Socket, 0, 10000) of
                {ok, Data} -> ok = ssl:send(Socket, [<<"Erlang heard: ">>, Data]);
                _ -> ok
            end,
            ssl:close(Socket);
        _ -> ok
    end.

%% "LABEL CLIENTRANDOM SECRET" with the two hex fields in lower case and the label as it is.
lower_hex(Line) ->
    case string:split(string:trim(Line), " ", all) of
        [Label, Random, Secret] -> Label ++ " " ++ string:lowercase(Random) ++ " " ++ string:lowercase(Secret);
        _ -> Line
    end.
