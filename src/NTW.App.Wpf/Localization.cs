using System.ComponentModel;

namespace NTW.App.Wpf;

/// <summary>
/// Spec §13 / AC-22 — UI language is switchable at runtime, not chosen at build time or by OS locale.
/// Strings live in code for the skeleton; they move to per-language resource dictionaries in plan stage 9.
/// </summary>
public sealed class Localization : INotifyPropertyChanged
{
    public static Localization Current { get; } = new();

    private string _language = "ru";

    public string Language
    {
        get => _language;
        set
        {
            if (_language == value) return;
            _language = value;
            // Refresh every binding: the whole UI re-reads its strings.
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        }
    }

    private static readonly Dictionary<string, (string Ru, string En)> Strings = new()
    {
        ["title"] = ("Диагностика сети (NTW)", "Network Troubleshooting Workbench"),
        ["quick"] = ("Быстрая диагностика", "Quick diagnostics"),
        ["target"] = ("Адрес (URL)", "Target (URL)"),
        ["diagnose"] = ("Диагностировать", "Diagnose"),
        ["useProxy"] = ("Через прокси", "Via proxy"),
        ["sspi"] = ("Использовать текущего пользователя Windows (NTLM/Kerberos)",
                    "Use current Windows user (NTLM/Kerberos)"),
        ["observed"] = ("Наблюдение", "Observed"),
        ["suspected"] = ("Предполагаемая причина", "Suspected"),
        ["confidence"] = ("Уверенность", "Confidence"),
        ["nextStep"] = ("Следующий шаг", "Next step"),
        ["evidence"] = ("Доказательства", "Evidence"),
        ["command"] = ("Выполняемая команда", "Command executed"),
        ["timing"] = ("Тайминг", "Timing"),
        ["capability"] = ("Возможности curl", "curl capabilities"),
        ["integrityOk"] = ("Целостность curl подтверждена", "curl integrity verified"),
        ["integrityUnknown"] = ("Эталонный хеш curl не задан", "no known-good curl hash configured"),
        ["language"] = ("Язык", "Language")
    };

    public string this[string key]
        => Strings.TryGetValue(key, out var pair)
            ? (_language == "ru" ? pair.Ru : pair.En)
            : key;

    public event PropertyChangedEventHandler? PropertyChanged;
}
