' GPT proxy switch -- double click to toggle tunnel + system proxy together.
' Runs hidden (no console window). All user-facing text comes from Python.
Option Explicit
Dim fso, sh, py, baseDir, runCmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

baseDir = fso.GetParentFolderName(WScript.ScriptFullName)
py = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Programs\Python\Python312\python.exe"

If Not fso.FileExists(py) Then
    MsgBox "Python not found:" & vbCrLf & py, 16, "GPT Proxy Switch"
    WScript.Quit 1
End If
If Not fso.FileExists(baseDir & "\tunnel_switch.py") Then
    MsgBox "tunnel_switch.py not found in:" & vbCrLf & baseDir, 16, "GPT Proxy Switch"
    WScript.Quit 1
End If

runCmd = """" & py & """ """ & baseDir & "\tunnel_switch.py"" toggle"
sh.Run runCmd, 0, True
