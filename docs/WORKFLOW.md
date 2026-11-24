# Team workflow

## Daily rhythm (2 hours, same time every day)
1. Start: post one line in the group chat: "Today I am doing task ID X".
2. Work. If stuck for more than 30 minutes, ask in the chat.
3. End: push your branch, post done / not done / blocked, and update the tracker sheet.

## Git rules
- main always works. Nobody commits directly to main.
- One branch per person: p1-parser, p2-rsa, p3-analysis, p4-dashboard.
- Commit small and often: git add . ; git commit -m "short clear message" ; git push
- To merge: open a pull request on GitHub, one teammate looks at it for 5 minutes, then merge.
- Start of each day: git checkout main ; git pull ; git checkout your-branch ; git merge main
- Never commit real emails (personal data). The .gitignore already blocks data/emails/real.

## If someone goes quiet
- 24 hours of silence: the lead messages them directly.
- 48 hours: the team splits their open Must tasks and tells the instructor if needed.
