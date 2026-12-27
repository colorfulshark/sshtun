using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using SSHTun.Core.Models;
using SSHTun.Core.Services;

namespace SSHTun.App.Dialogs;

/// <summary>
/// Native WinUI 3 ContentDialog for adding/editing an SSH host.
/// Sensitive secrets (SSH password / private key passphrase) are saved into Windows Credential
/// Manager and passed to the Rust daemon as `keyring://host/<id>/<kind>` references.
/// </summary>
public static class HostEditorDialog
{
    public static async Task<HostConfigDto?> ShowAsync(
        XamlRoot xamlRoot,
        HostConfigDto? existing,
        IReadOnlyList<HostConfigDto> allHosts,
        CredentialManagerService credentials)
    {
        bool isEdit = existing is not null;

        var errorBar = new InfoBar
        {
            Severity = InfoBarSeverity.Error,
            IsOpen = false,
            IsClosable = false,
        };

        var idBox = new TextBox
        {
            Header = "Host ID (Alias)",
            PlaceholderText = "e.g. prod-jump",
            Text = existing?.Id ?? string.Empty,
            IsReadOnly = isEdit,
        };

        var hostBox = new TextBox
        {
            Header = "Hostname / IP",
            PlaceholderText = "203.0.113.10 or jump.example.com",
            Text = existing?.Hostname ?? string.Empty,
        };

        var portBox = new NumberBox
        {
            Header = "SSH Port",
            Minimum = 1,
            Maximum = 65535,
            Value = existing?.Port ?? 22,
            SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact,
        };

        var userBox = new TextBox
        {
            Header = "Username",
            Text = existing?.Username ?? Environment.UserName,
        };

        var authCombo = new ComboBox
        {
            Header = "Authentication Method",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[]
            {
                "Private Key (Ed25519 / RSA / ECDSA)",
                "Windows OpenSSH Agent",
                "Password (stored in Windows Credential Manager)",
            },
            SelectedIndex = existing?.Auth.Type switch
            {
                "agent" => 1,
                "password" => 2,
                _ => 0,
            },
        };

        string defaultKey = existing?.Auth.KeyPath
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "id_ed25519");

        var keyPathBox = new TextBox
        {
            Header = "Private Key Path",
            Text = defaultKey,
        };

        bool hasExistingPassphrase = existing?.Auth.Passphrase is not null;
        var passphraseBox = new PasswordBox
        {
            Header = hasExistingPassphrase
                ? "Key Passphrase (stored in Credential Manager — leave blank to keep)"
                : "Key Passphrase (optional, stored in Credential Manager)",
        };

        var agentPipeBox = new TextBox
        {
            Header = "SSH Agent Named Pipe (blank = \\\\.\\pipe\\openssh-ssh-agent)",
            Text = existing?.Auth.SocketPath ?? string.Empty,
        };

        bool hasExistingPassword = existing?.Auth.Type == "password" && !string.IsNullOrEmpty(existing.Auth.Password);
        var passwordBox = new PasswordBox
        {
            Header = hasExistingPassword
                ? "SSH Password (stored in Credential Manager — leave blank to keep)"
                : "SSH Password (stored in Credential Manager)",
        };

        var jumpOptions = new List<string> { "(None)" };
        int selectedJump = 0;
        foreach (var h in allHosts)
        {
            if (string.Equals(h.Id, existing?.Id, StringComparison.Ordinal)) continue;
            if (string.Equals(h.Id, existing?.ProxyJump, StringComparison.Ordinal))
            {
                selectedJump = jumpOptions.Count;
            }
            jumpOptions.Add(h.Id);
        }

        var jumpCombo = new ComboBox
        {
            Header = "ProxyJump Bastion Host",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = jumpOptions,
            SelectedIndex = selectedJump,
        };

        var policyCombo = new ComboBox
        {
            Header = "Host Key Verification Policy (TOFU)",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[]
            {
                "Accept New (TOFU)",
                "Interactive Prompt (Dialog + Toast)",
                "Strict (known_hosts only)",
                "Insecure Accept All (testing only)",
            },
            SelectedIndex = existing?.HostKeyPolicy switch
            {
                HostKeyPolicies.Interactive => 1,
                HostKeyPolicies.Strict => 2,
                HostKeyPolicies.InsecureAcceptAll => 3,
                _ => 0,
            },
        };

        void SyncAuthVisibility()
        {
            int idx = authCombo.SelectedIndex;
            keyPathBox.Visibility = idx == 0 ? Visibility.Visible : Visibility.Collapsed;
            passphraseBox.Visibility = idx == 0 ? Visibility.Visible : Visibility.Collapsed;
            agentPipeBox.Visibility = idx == 1 ? Visibility.Visible : Visibility.Collapsed;
            passwordBox.Visibility = idx == 2 ? Visibility.Visible : Visibility.Collapsed;
        }

        SyncAuthVisibility();
        authCombo.SelectionChanged += (_, _) => SyncAuthVisibility();

        var form = new StackPanel { Spacing = 10, MinWidth = 440 };
        form.Children.Add(errorBar);
        form.Children.Add(idBox);
        form.Children.Add(hostBox);
        form.Children.Add(portBox);
        form.Children.Add(userBox);
        form.Children.Add(authCombo);
        form.Children.Add(keyPathBox);
        form.Children.Add(passphraseBox);
        form.Children.Add(agentPipeBox);
        form.Children.Add(passwordBox);
        form.Children.Add(jumpCombo);
        form.Children.Add(policyCombo);

        var scroll = new ScrollViewer
        {
            MaxHeight = 520,
            Content = form,
        };

        var dialog = new ContentDialog
        {
            XamlRoot = xamlRoot,
            Title = isEdit ? $"Edit SSH Host — {existing!.Id}" : "Add SSH Host",
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            Content = scroll,
        };

        HostConfigDto? result = null;
        dialog.PrimaryButtonClick += (_, args) =>
        {
            errorBar.IsOpen = false;
            var id = idBox.Text.Trim();
            var hostname = hostBox.Text.Trim();
            var username = userBox.Text.Trim();
            var portVal = double.IsNaN(portBox.Value) ? 22 : (int)Math.Round(portBox.Value);

            if (string.IsNullOrWhiteSpace(id))
            {
                errorBar.Message = "Host ID cannot be empty.";
                errorBar.IsOpen = true;
                args.Cancel = true;
                return;
            }
            if (string.IsNullOrWhiteSpace(hostname))
            {
                errorBar.Message = "Hostname / IP cannot be empty.";
                errorBar.IsOpen = true;
                args.Cancel = true;
                return;
            }
            if (portVal is < 1 or > 65535)
            {
                errorBar.Message = "SSH Port must be between 1 and 65535.";
                errorBar.IsOpen = true;
                args.Cancel = true;
                return;
            }
            if (string.IsNullOrWhiteSpace(username))
            {
                errorBar.Message = "Username cannot be empty.";
                errorBar.IsOpen = true;
                args.Cancel = true;
                return;
            }

            AuthMethodDto auth;
            if (authCombo.SelectedIndex == 0)
            {
                var kp = keyPathBox.Text.Trim();
                if (string.IsNullOrWhiteSpace(kp))
                {
                    errorBar.Message = "Private key path cannot be empty.";
                    errorBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }

                string? passphraseRef = existing?.Auth.Passphrase;
                if (!string.IsNullOrEmpty(passphraseBox.Password))
                {
                    var key = CredentialManagerService.HostPassphraseKey(id);
                    credentials.SetSecret(key, passphraseBox.Password, username);
                    passphraseRef = CredentialManagerService.ToKeyringReference(key);
                }
                auth = AuthMethodDto.PrivateKey(kp, passphraseRef);
            }
            else if (authCombo.SelectedIndex == 1)
            {
                auth = AuthMethodDto.Agent(agentPipeBox.Text.Trim());
            }
            else
            {
                string? pwdRef = existing?.Auth.Type == "password" ? existing.Auth.Password : null;
                if (!string.IsNullOrEmpty(passwordBox.Password))
                {
                    var key = CredentialManagerService.HostPasswordKey(id);
                    credentials.SetSecret(key, passwordBox.Password, username);
                    pwdRef = CredentialManagerService.ToKeyringReference(key);
                }
                if (string.IsNullOrEmpty(pwdRef))
                {
                    errorBar.Message = "Please enter an SSH password.";
                    errorBar.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
                auth = AuthMethodDto.PasswordAuth(pwdRef);
            }

            string? proxyJump = jumpCombo.SelectedIndex > 0
                ? jumpOptions[jumpCombo.SelectedIndex]
                : null;

            string policy = policyCombo.SelectedIndex switch
            {
                1 => HostKeyPolicies.Interactive,
                2 => HostKeyPolicies.Strict,
                3 => HostKeyPolicies.InsecureAcceptAll,
                _ => HostKeyPolicies.AcceptNew,
            };

            result = new HostConfigDto
            {
                Id = id,
                Name = id,
                Hostname = hostname,
                Port = (ushort)portVal,
                Username = username,
                Auth = auth,
                ProxyJump = proxyJump,
                HostKeyPolicy = policy,
                KnownHostsPath = existing?.KnownHostsPath,
                Keepalive = existing?.Keepalive ?? new KeepaliveConfigDto(),
                ConnectTimeoutSecs = existing?.ConnectTimeoutSecs ?? 15,
                Tags = existing?.Tags ?? [],
            };
        };

        var res = await dialog.ShowAsync();
        return res == ContentDialogResult.Primary ? result : null;
    }
}
