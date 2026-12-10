#!/usr/bin/env escript
%% Erlang/OTP 29's public_key (1.21.10, in OTP 29.2) checks the ML-DSA hierarchies /ca makes (checklist row 4.4h.53).
%%
%% Usage: escript tools/enterprise-pki/erlang_x509_agrees.escript PKI_DIR
%%
%% PKI_DIR is the enterprise-pki/ that src/lib/pki/enterprisePkiExport.test.ts writes. Erlang's public_key reads ML-DSA
%% keys and signatures (RFC 9881) but no composite of RFC 10073, so this reads the hierarchies of cases.tsv whose four
%% tiers are ML-DSA alone, as tools/enterprise-pki/go_x509_agrees.go does. For each it reports what public_key says of:
%%   - the path from the root, the trust anchor, through the two CAs to the end entity (pkix_path_validation, RFC 5280
%%     section 6.1, with its default options);
%%   - each certificate's signature under its issuer's key (pkix_verify);
%%   - each request's signature under the key it carries (verify, over the request's certificationRequestInfo as it
%%     was signed; public_key has no function for a request, so its bytes are cut out here);
%%   - the issuing CA's CRL: its signature under the issuing CA's key (pkix_crl_verify), whether it is current, and
%%     whether the end entity is on it.
%%
%% Time: the hierarchies are made at a fixed instant, the fourth column of cases.tsv, and are judged a minute after it,
%% as Go judges them. pkix_path_validation takes no time and checks each certificate's validity against the clock, so
%% its verify_fun judges validity at that minute instead: a certificate is refused as cert_expired if that minute is
%% outside its validity, whatever the clock says, and accepted otherwise. Everything else in the path is
%% public_key's. A CRL is current if that minute is at or after its thisUpdate and before its nextUpdate.
%%
%% What it says of each case is pinned in expected/0, with why it differs from /ca where it does. It prints one line
%% per case and, if every one is as pinned, a summary; it exits 1 otherwise.

-include_lib("public_key/include/public_key.hrl").

-define(TIERS, ["root", "intermediate", "issuing", "end-entity"]).
%% Seconds from the Gregorian epoch to the Unix epoch.
-define(UNIX_EPOCH, 62167219200).

%% What Erlang/OTP 29's public_key says of each ML-DSA hierarchy, as the first run found it (OTP 29.1.3, 2026-12-03) and
%% OTP 29.2 still says it (2026-12-10). Each of /ca's breakages is refused where public_key looks, but three: an end
%% entity outliving its issuer, which RFC 5280 does not make a rule; a CRL number that does not increase, which only a
%% relying party that remembers the last number can tell (Go, Bouncy Castle and OpenSSL pass both too, rows 4.4h.4,
%% 4.4h.6 and 4.4h.33); and an issuing CA without cRLSign signing the CRL, since pkix_crl_verify checks the signature
%% alone. public_key looks for cRLSign in pkix_crls_validate, which judges the CRL against the clock and takes no time,
%% so it is not used here.
expected() ->
    #{
      "ml-dsa-good" => "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
      %% The end entity's request does not verify, so /ca issued no end entity and there is no path to build.
      "ml-dsa-request-signature" => "no end entity; signatures ok; requests end-entity refused; CRL signature ok, current true, end entity on it false",
      %% An intermediate without cA: public_key refuses the path at the issuing CA it signed.
      "ml-dsa-intermediate-not-ca" => "path {bad_cert,missing_basic_constraint}; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
      "ml-dsa-path-length" => "path {bad_cert,max_path_length_reached}; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
      "ml-dsa-beyond-issuer" => "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
      %% An issuing CA without keyCertSign: public_key refuses the path at the end entity it signed.
      "ml-dsa-no-cert-sign" => "path {bad_cert,invalid_key_usage}; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
      "ml-dsa-revoked" => "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it true",
      "ml-dsa-stale-crl" => "path ok; signatures ok; requests ok; CRL signature ok, current false, end entity on it false",
      "ml-dsa-crl-other-key" => "path ok; signatures ok; requests ok; CRL signature refused, current true, end entity on it false",
      "ml-dsa-crl-number" => "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false",
      "ml-dsa-no-crl-sign" => "path ok; signatures ok; requests ok; CRL signature ok, current true, end entity on it false"
     }.

main([Dir]) ->
    {ok, Cases} = file:read_file(filename:join(Dir, "cases.tsv")),
    Lines = [binary_to_list(L) || L <- binary:split(Cases, <<"\n">>, [global]), L =/= <<>>],
    Seen = [check(Dir, string:split(Line, "\t", all)) || Line <- Lines],
    Checked = [S || S <- Seen, S =/= skip],
    Expected = expected(),
    Bad = lists:sum([report(Name, Said, maps:find(Name, Expected)) || {Name, Said} <- Checked]),
    Missing = [N || N <- maps:keys(Expected), not lists:keymember(N, 1, Checked)],
    [io:format("FAIL ~s: pinned but not in cases.tsv~n", [N]) || N <- lists:sort(Missing)],
    case {Bad + length(Missing), length(Checked)} of
        {0, N} when N > 0 ->
            io:format("Erlang/OTP ~s's public_key ~s says of /ca's ~b ML-DSA hierarchies what is pinned~n",
                      [otp_version(), app_version(public_key), N]);
        _ -> halt(1)
    end;
main(_) ->
    io:format("usage: erlang_x509_agrees.escript PKI_DIR~n"),
    halt(2).

report(Name, Said, {ok, Said}) -> io:format("ok   ~s: ~s~n", [Name, Said]), 0;
report(Name, Said, {ok, Want}) -> io:format("FAIL ~s: ~s~n     pinned: ~s~n", [Name, Said, Want]), 1;
report(Name, Said, error) -> io:format("FAIL ~s: ~s~n     not pinned~n", [Name, Said]), 1.

check(Dir, [Name, _Breakage, _Tier, MadeAt, Algs | _]) ->
    case string:find(Algs, "id-") of
        nomatch -> {Name, describe(filename:join(Dir, "hierarchies"), Name, ?UNIX_EPOCH + list_to_integer(MadeAt) div 1000 + 60)};
        _ -> skip % a composite tier: public_key has none
    end;
check(_, _) -> skip.

describe(H, Name, At) ->
    File = fun(I, Suffix) -> filename:join(H, io_lib:format("~s-~b-~s~s.pem", [Name, I, lists:nth(I + 1, ?TIERS), Suffix])) end,
    Certs = [{I, Der} || I <- [0, 1, 2, 3], {ok, Der} <- [pem(File(I, ""))]],
    Path = case lists:keyfind(3, 1, Certs) of
               {3, EE} ->
                   {0, Root} = lists:keyfind(0, 1, Certs),
                   Chain = [Der || {I, Der} <- Certs, I > 0, I < 3] ++ [EE],
                   try public_key:pkix_path_validation(Root, Chain, [{verify_fun, {fun verify_at/3, At}}]) of
                       {ok, _} -> "path ok";
                       {error, Reason} -> "path " ++ term(Reason)
                   catch Class:Error -> "path raised " ++ term({Class, Error})
                   end;
               false -> "no end entity"
           end,
    Signatures = [lists:nth(I + 1, ?TIERS) ++ " refused" || {I, Der} <- Certs, I > 0,
                  {_, Issuer} <- [lists:keyfind(I - 1, 1, Certs)], not public_key:pkix_verify(Der, key_of(Issuer))],
    Requests = [lists:nth(I + 1, ?TIERS) ++ " refused" || I <- [1, 2, 3], {ok, Der} <- [pem(File(I, "-request"))],
                not request_verifies(Der)],
    Crl = case {pem(filename:join(H, Name ++ "-crl.pem")), lists:keyfind(2, 1, Certs)} of
              {{ok, CrlDer}, {2, Issuing}} ->
                  [crl(CrlDer, Issuing, lists:keyfind(3, 1, Certs), At)];
              _ -> []
          end,
    lists:flatten(lists:join("; ", [Path, "signatures " ++ ok_or(Signatures), "requests " ++ ok_or(Requests)] ++ Crl)).

%% Validity judged at the hierarchy's minute rather than the clock; every other event as public_key's default does.
verify_at(OtpCert, {bad_cert, cert_expired}, At) -> at_minute(OtpCert, At);
verify_at(_, {bad_cert, _} = Reason, _) -> {fail, Reason};
verify_at(_, {extension, _}, At) -> {unknown, At};
verify_at(OtpCert, valid, At) -> at_minute(OtpCert, At);
verify_at(OtpCert, valid_peer, At) -> at_minute(OtpCert, At).

at_minute(OtpCert, At) ->
    {'Validity', NotBefore, NotAfter} = (OtpCert#'OTPCertificate'.tbsCertificate)#'OTPTBSCertificate'.validity,
    case seconds(NotBefore) =< At andalso At =< seconds(NotAfter) of
        true -> {valid, At};
        false -> {fail, {bad_cert, cert_expired}}
    end.

crl(CrlDer, Issuing, EndEntity, At) ->
    #'CertificateList'{tbsCertList = Tbs} = public_key:der_decode('CertificateList', CrlDer),
    Current = seconds(Tbs#'TBSCertList'.thisUpdate) =< At andalso At < seconds(Tbs#'TBSCertList'.nextUpdate),
    Revoked = case {EndEntity, Tbs#'TBSCertList'.revokedCertificates} of
                  {{3, EE}, Entries} when is_list(Entries) ->
                      Serial = (public_key:pkix_decode_cert(EE, plain))#'Certificate'.tbsCertificate#'TBSCertificate'.serialNumber,
                      lists:any(fun(E) -> element(2, E) =:= Serial end, Entries);
                  _ -> false
              end,
    Signature = case public_key:pkix_crl_verify(CrlDer, Issuing) of true -> "ok"; false -> "refused" end,
    io_lib:format("CRL signature ~s, current ~p, end entity on it ~p", [Signature, Current, Revoked]).

%% A request's signature under the key it carries, over its certificationRequestInfo as it was signed (the bytes are
%% cut from the DER, so nothing is re-encoded).
request_verifies(Der) ->
    {_, Request, _} = tlv(Der),
    {Info, InfoContent, AfterInfo} = tlv(Request),
    {_, _, AfterAlgorithm} = tlv(AfterInfo),
    {_, <<0, Signature/binary>>, _} = tlv(AfterAlgorithm),
    {_, _, AfterVersion} = tlv(InfoContent),
    {_, _, AfterSubject} = tlv(AfterVersion),
    {Spki, _, _} = tlv(AfterSubject),
    Key = public_key:pem_entry_decode({'SubjectPublicKeyInfo', Spki, not_encrypted}),
    public_key:verify(Info, none, Signature, Key).

%% One DER element from the front of a binary: the whole element, its contents and what follows it.
tlv(Bin = <<_Tag, First, _/binary>>) ->
    {HeaderLength, Length} = case First of
                                 L when L < 128 -> {2, L};
                                 N -> K = N - 128, <<_:16, L:K/unit:8, _/binary>> = Bin, {2 + K, L}
                             end,
    <<Whole:(HeaderLength + Length)/binary, Rest/binary>> = Bin,
    <<_:HeaderLength/binary, Content/binary>> = Whole,
    {Whole, Content, Rest}.

key_of(CertDer) ->
    #'Certificate'{tbsCertificate = #'TBSCertificate'{subjectPublicKeyInfo = Spki}} = public_key:pkix_decode_cert(CertDer, plain),
    public_key:pem_entry_decode({'SubjectPublicKeyInfo', public_key:der_encode('SubjectPublicKeyInfo', Spki), not_encrypted}).

pem(Path) ->
    case file:read_file(Path) of
        {ok, Bin} -> case public_key:pem_decode(Bin) of [{_, Der, not_encrypted} | _] -> {ok, Der}; _ -> error end;
        _ -> error
    end.

%% UTCTime (YYMMDDHHMMSSZ, a two-digit year below 50 being 20YY, RFC 5280 section 4.1.2.5.1) or GeneralizedTime
%% (YYYYMMDDHHMMSSZ) in Gregorian seconds, the unit At is given in.
seconds({utcTime, [Y1, Y2 | Rest]}) ->
    YY = list_to_integer([Y1, Y2]),
    seconds({generalTime, integer_to_list(if YY < 50 -> 2000 + YY; true -> 1900 + YY end) ++ Rest});
seconds({generalTime, [Y1, Y2, Y3, Y4, M1, M2, D1, D2, H1, H2, Mi1, Mi2, S1, S2, $Z]}) ->
    calendar:datetime_to_gregorian_seconds({{list_to_integer([Y1, Y2, Y3, Y4]), list_to_integer([M1, M2]), list_to_integer([D1, D2])},
                                            {list_to_integer([H1, H2]), list_to_integer([Mi1, Mi2]), list_to_integer([S1, S2])}}).

ok_or([]) -> "ok";
ok_or(Refused) -> lists:join(", ", Refused).

term(T) -> lists:flatten(io_lib:format("~0p", [T])).

otp_version() ->
    {ok, V} = file:read_file(filename:join([code:root_dir(), "releases", erlang:system_info(otp_release), "OTP_VERSION"])),
    string:trim(binary_to_list(V)).

app_version(App) ->
    _ = application:load(App),
    {ok, V} = application:get_key(App, vsn),
    V.
