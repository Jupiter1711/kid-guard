@echo off
robocopy \\VBoxSvr\ogk\agent C:\ogk\agent /MIR /XF state.json /NFL /NDL /NJH /NJS
echo Da chep agent moi nhat vao C:\ogk\agent
pause
