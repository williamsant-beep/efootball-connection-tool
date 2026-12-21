
          ______________________
         /        /\            \
        /        /  \            \            E F O O T B A L L
o------/--------/    \    /-------\-----o     C O N N E C T I O N   T O O L
       \              \  /        /           =============================
        \              \/        /            NET.LINK // LIVE MATCH MONITOR
         \______________________/

                    VERSION 1   //   CREATED BY xPR1MA

==============================================================================

A free Windows app that shows you, live, how good your connection to your
current eFootball match is, and helps you get your PC and network ready to
play.


FEATURES
--------

* Live match connection
    Ping, packet loss, jitter, packet rate, bandwidth and lag spikes for the
    match you're in, with an overall rating: GOOD, FAIR or POOR. Shows
    DISCONNECTED when you're not in a match.

* Server or P2P
    Tells you whether the match runs on a dedicated server or
    person-to-person (P2P), and which country it's in, shown on a world map.

* Live heartbeat graph
    Click the graph to switch between ping, packet timing, packet rate,
    internet and router.

* Opponent quick check
    In P2P matches, a pop-up (with a sound) rates the connection to your
    opponent while you can still accept or decline.

* Match summary
    A pop-up at the end of each match showing how smooth it was.

* In-game monitor
    A small see-through window that stays on top of the game with the graph
    and key numbers. Drag to move, mouse wheel to resize.

* Servers page
    Lists the eFootball servers your PC has used, with live ping to each.
    It fills itself in as you play.

* Test my connection
    A 10-second check before you play. It tells you where any problem is:
    your home network, your internet provider, or the route to the servers.
    An optional load test checks for lag while your line is busy
    ("bufferbloat").

* Controller and game latency
    Controller polling rate, and the game's frame rate and frame times.

* Optimize tab
    Optional one-click fixes. Each one runs only when you click it:
      - set eFootball to High priority
      - close bandwidth-hungry apps
      - switch to the High performance power plan (with Restore)
      - network tweaks (with Revert)
      - flush the DNS cache


REQUIREMENTS
------------

* Windows 10 or 11
* eFootball for PC (Steam or Xbox app / Microsoft Store)
* Nothing else to install. The app uses PowerShell and .NET, which come
  with Windows.


HOW TO USE
----------

1. Put "eFootball Connection Tool.bat" in a folder of its own,
   e.g. Documents\eFootball Connection Tool.
2. Double-click it.
3. Click YES on the administrator prompt. Admin rights are needed to read
   your match traffic. Without them the app runs in limited mode and can't
   detect matches.
4. Start eFootball and play. The app finds the game and your match
   automatically.

TIP: Click "POP OUT: IN-GAME MONITOR" to keep an eye on your connection
while you play. Run the game in borderless or windowed mode so the monitor
can show on top of it.

WINDOWS WARNING: Windows may show "Windows protected your PC" because the
app isn't from a known publisher. Click "More info", then "Run anyway".


SAFETY AND PRIVACY
------------------

* Doesn't touch the game
    The app never reads or changes eFootball's memory or game files. It only
    watches network traffic, the same way Windows' own tools do (using
    pktmon, which is built into Windows).

* Can't affect your match
    It never disconnects you or resets your network adapter.

* Your data stays on your PC
    To show a server's location it looks up that server's address at
    ipinfo.io. Nothing about you is sent.

* Opponents
    For P2P opponents, only their country is shown. Their address is never
    saved.

* Connection test
    Pings your router, 1.1.1.1 and the eFootball servers. The optional load
    test downloads about 25 MB of test data from speed.cloudflare.com.

* Files it creates
    %TEMP%\efnt                              logs and settings
    %LOCALAPPDATA%\eFootballConnectionTool   icon
    efnt-backup.json (next to the app)       your original settings, so
                                             tweaks can be reverted


GOOD TO KNOW
------------

* Server matches
    In Division / server matches, the game only connects to the match server
    after both players accept, so the opponent quick check can't appear in
    time for those. Use "Test my connection" before you queue instead.

* What it can't measure
    The app measures your side of the connection. Lag that comes from the
    server or from your opponent's connection can't be fixed from your PC.
    The app tells you when your side is clean.


UNINSTALL
---------

1. If you used the network tweaks or power plan, click Revert / Restore on
   the Optimize tab first.
2. Delete the app's folder.
3. Optionally delete %TEMP%\efnt and %LOCALAPPDATA%\eFootballConnectionTool.


DISCLAIMER
----------

This is an unofficial fan-made tool. It is not affiliated with, endorsed by
or connected to KONAMI. eFootball is a trademark of KONAMI. Use at your own
risk.

==============================================================================
                    eFootball Connection Tool  -  version 1
                             Created by xPR1MA
==============================================================================
