' Family Elevate launcher: starts the Request Admin window (or, with the argument "notifier",
' the background notifier) with no console window flashing up.
Option Explicit
Dim fso, sh, dir, script, ps
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
script = "RequestAdmin.ps1"
If WScript.Arguments.Count > 0 Then
    If LCase(WScript.Arguments(0)) = "notifier" Then script = "Notifier.ps1"
End If
ps = sh.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\WindowsPowerShell\v1.0\powershell.exe"
sh.Run """" & ps & """ -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & dir & "\" & script & """", 0, False
