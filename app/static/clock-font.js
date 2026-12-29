/* 从 soojoy.net 网页端 games.js 复刻的 ASCII 大字时钟字体与排版（d23 锁屏）。
   原站：https://www.soojoy.net/games.js （clock 小游戏）。仅字体数据与字形拼接函数，无游戏逻辑。 */
window.CLOCK_FONT = {"big":["    .XEEEEb          ,:LHL         :LEEEEEG       .CNEEEEE8              bMNj       NHKKEEEEEX          1LEEE1    KEEEEEEEKNMHH      8EEEEEL.        cEEEEEO    ","   MEEEUXEEE8      jNEEEEE        EEEEHMEEEEU     EEEELLEEEEc           NEEEU      7EEEEEEEEEK       :EEEEEEN,    EEEEEEEEEEEEE    OEEEGC8EEEM     1EEELOLEEE3  ","  NEE.    OEEC     EY\" MEE        OC      LEEc    :\"      EEE          EEGEE3      8EN              MEEM.                  :EE.   1EEj     :EEO   1EE3     DEEc "," ,EEj      EEE         HEE                 EEE            cEE:        EEU EEJ      NEC             EEE                     EEJ    EEE       EEE   EEN       KEE "," HEE       jEE1        NEE                 EEE            EEE        EEM  EEJ      EE             LEE   ..                EEK     DEEj     :EE7  ,EE1       jEE "," EEH        EEZ        KEE                :EE1      .::jZEEG        EEU   EEJ     .EEEEEENC       EE77EEEEEEL            NEE       UEENj  bEE7   .EEX       :EE.",".EEZ        EEM        KEE                EEK       EEEEEEC       .EEc    EEC     :X3DGMEEEEU    3EEEED.\".GEEE.         CEE.         EEEEEEE      EEEj     :EEE "," EEZ        EEM        KEE              :EEK           \"jNEEZ    :EE      EE7             MEEU   LEEb       EEE        .EE8        DEEL:.8EEEM     NEEENMEEEHEE "," EEN       .EEG        KEE             bEEG               7EEM  jEEN738ODDEEM3b            EEE   MEE        8EE,       EEE        EEE      ,EEE     .bEEEEC XEE "," LEE       3EE:        KEE           .EEE,                 EEE  LEEEEEEEEEEEEEE            XEE   8EE        cEE:      NEE        7EE1       jEE1           :EE: "," .EEc      EEE         KEE          bEED                   EEE            EE1              EEE    EEX       EEE      3EE:        cEEc       7EEj          CEEG  ","  MEE7    NEE.         EEE        jEEK            C       EEE1            EEC     j      :EEE     CEEG     LEEj     .EEU          EEE:     .EEE         1EEEJ   ","   bEEEEEEEE.          EEE       NEEEEEEEEEEEE   bEEEEEEEEEE7             EEd    JEEEEEEEEEN       jEEEEEEEEE7     .EEE            KEEEEHEEEEL     8EEEEEEX     ","     DEEEL7            CGD       3GD3DOGGGGGUX    :DHEEEN8.               bUd     7GNEEEMc           7LEEEX:       1XG               JHEEEM1       COLIN\"       "],"small":[".oPYo.  .o    .oPYo. .oPYo.    .8  oooooo .pPYo. oooooo  .PY.  .oPYo. ","8   o8   8        `8     `8   d\"8  8      8         .o\"  8  8  8\"  `8 ","8  P 8   8       oP\"   .oP\"  d\" 8  8pPYo. 8oPYo.   .o\"  .oPYo. 8.  .8 ","8 d  8   8    .oP\"      `b. Pooooo     `8 8\"  `8  .o\"   8\"  `8 `YooP8 ","8o   8   8    8\"         :8     8      .P 8.  .P .o\"    8.  .P     .P ","`YooP\"  o8o   8ooooo `YooP\"     8  `YooP\" `YooP\" o\"     `YooP\" `YooP\" "],"bigColon":["     ","     ","     "," @@  "," @@  ","     ","     ","     ","     ","     "," @@  "," @@  ","     ","     ","     "],"smallColon":["  ","x ","  ","  ","x ","  "]};

  
window.clockGlyphs = function clockGlyphs(str, f) {
    var num = f.num, colon = f.colon;
    var w = num[0].length / 10;
    var rows = [];
    var y;
    for (y = 0; y < num.length; y++) rows.push("");
    for (var i = 0; i < str.length; i++) {
      var ch = str.charAt(i);
      for (y = 0; y < num.length; y++) {
        if (ch === ":") rows[y] += colon[y];
        else rows[y] += num[y].slice(parseInt(ch, 10) * w, parseInt(ch, 10) * w + w);
      }
    }
    return rows.join("\n");
  };
