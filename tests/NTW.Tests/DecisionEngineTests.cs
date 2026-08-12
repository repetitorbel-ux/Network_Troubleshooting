using NTW.Core.Model;
using NTW.Core.Rules;
using Xunit;

namespace NTW.Tests;

public class DecisionEngineTests
{
    private static readonly DecisionEngine Engine = new(BuiltInRules.All());

    private static NormalizedResult Http(Action<NormalizedResult> configure)
    {
        var r = new NormalizedResult
        {
            TestType = TestType.Http,
            Target = new TargetInfo { Host = "svc.example.com", Port = 443, Scheme = "https" }
        };
        configure(r);
        return r;
    }

    [Fact]
    public void Facts_are_confirmed_and_hypotheses_are_not() // AC-18
    {
        var refused = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Failure;
            r.Errors.Add(ErrorClass.CONNECTION_REFUSED);
        }), new RunContext());

        Assert.Equal(Confidence.Confirmed, refused.Observed is not null ? refused.Confidence : Confidence.Unknown);
        Assert.Contains("refused", refused.Observed!, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(refused.Suspected);            // the cause remains a hypothesis
        Assert.Contains("hypothesis.dns", refused.Excluded);

        var reset = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Failure;
            r.Errors.Add(ErrorClass.CONNECTION_RESET);
        }), new RunContext());
        Assert.Equal(Confidence.Suspected, reset.Confidence); // weak signal stays weak
    }

    [Fact]
    public void Unmatched_failure_never_invents_a_root_cause()
    {
        var result = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Failure;
            r.Errors.Add(ErrorClass.UNKNOWN);
        }), new RunContext());

        Assert.Equal(Confidence.Unknown, result.Confidence);
        Assert.Null(result.Suspected);
    }

    [Fact]
    public void Internal_ca_on_internal_host_is_normal_but_external_host_signals_inspection() // §5.5
    {
        var internalHost = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Success;
            r.ParsedResult = new TlsParsed
            {
                TargetIsInternal = true, IssuerCn = "Corp Issuing CA 01",
                VerifyResult = 0, NotAfter = DateTimeOffset.Now.AddYears(1)
            };
        }), new RunContext());

        Assert.Equal(Confidence.Confirmed, internalHost.Confidence);
        Assert.Contains("hypothesis.tls-inspection", internalHost.Excluded);
        Assert.Null(internalHost.Suspected);

        var externalHost = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Success;
            r.ParsedResult = new TlsParsed
            {
                TargetIsInternal = false, IssuerCn = "Corp TLS Inspection CA",
                VerifyResult = 0, NotAfter = DateTimeOffset.Now.AddYears(1)
            };
        }), new RunContext());

        Assert.Equal(Confidence.Likely, externalHost.Confidence);
        Assert.Contains("inspection", externalHost.Suspected!, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(externalHost.Evidence, e => e.SourceField == "parsed.IssuerCn");
    }

    [Fact]
    public void Public_ca_on_external_host_does_not_trigger_inspection_rule()
    {
        var result = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Success;
            r.ParsedResult = new TlsParsed
            {
                TargetIsInternal = false, IssuerCn = "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
                IssuerOrganization = "DigiCert Inc", VerifyResult = 0, NotAfter = DateTimeOffset.Now.AddMonths(6)
            };
        }), new RunContext());

        Assert.NotEqual("Certificate for an external host was issued by an unexpected (likely internal) CA.", result.Observed);
    }

    [Fact]
    public void Expired_certificate_outranks_the_inspection_heuristic()
    {
        var result = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Failure;
            r.Errors.Add(ErrorClass.CERTIFICATE_ERROR);
            r.ParsedResult = new TlsParsed
            {
                TargetIsInternal = false, IssuerCn = "Corp CA",
                NotAfter = DateTimeOffset.Now.AddDays(-3), VerifyResult = 10
            };
        }), new RunContext());

        Assert.Contains("expired", result.Observed!, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Confidence.Confirmed, result.Confidence);
    }

    [Fact]
    public void Ipv6_absent_locally_is_a_normal_finding_not_a_fault() // §5.2
    {
        var result = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Partial;
            r.Errors.Add(ErrorClass.IPv6_UNAVAILABLE_LOCAL);
        }), new RunContext());

        Assert.Equal(Confidence.Confirmed, result.Confidence);
        Assert.Contains("IPv4-only", result.Observed!);
        Assert.Contains("hypothesis.ipv6-routing-broken", result.Excluded);
    }

    [Fact]
    public void Server_error_excludes_network_layers()
    {
        var result = Engine.Analyze(Http(r =>
        {
            r.Status = ResultStatus.Partial;
            r.Errors.Add(ErrorClass.HTTP_5XX);
            r.ParsedResult = new HttpParsed { StatusCode = 503 };
            r.Duration = new PhaseTiming { TotalMs = 120, TtfbMs = 90 };
        }), new RunContext());

        Assert.Contains("hypothesis.tcp-path", result.Excluded);
        Assert.Contains("hypothesis.tls", result.Excluded);
        Assert.Contains("application owner", result.NextStep!);
    }

    [Fact]
    public void Broken_rule_cannot_break_a_run()
    {
        var engine = new DecisionEngine(new[]
        {
            new Rule
            {
                Id = "boom", AppliesTo = new[] { TestType.Http }, Priority = 1,
                When = (_, _) => throw new InvalidOperationException("bad rule"),
                Observed = "never", NextStep = "never"
            }
        }.Concat(BuiltInRules.All()));

        var result = engine.Analyze(Http(r => r.Status = ResultStatus.Success), new RunContext());
        Assert.NotEqual("never", result.Observed);
    }
}
