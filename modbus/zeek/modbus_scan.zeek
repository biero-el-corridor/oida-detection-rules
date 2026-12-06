# Detection comportementale d'un scan de codes de fonction Modbus
# Compte les codes distincts par source sur une fenetre. Au-dela du seuil, alerte.
# Complementaire de Suricata : attrape un scan meme sur des codes sans signature.

@load base/protocols/modbus

module ModbusScan;

export {
    redef enum Notice::Type += { Function_Scan };
    const scan_threshold = 6 &redef;      # codes distincts avant alerte
    const scan_window = 60sec &redef;     # fenetre glissante
}

# codes vus par source, remis a zero apres la fenetre
global seen: table[addr] of set[count] &create_expire = scan_window;

event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
    {
    if ( ! is_orig ) return;              # requetes du client uniquement
    local src = c$id$orig_h;
    if ( src !in seen )
        seen[src] = set();
    add seen[src][headers$function_code];

    if ( |seen[src]| == scan_threshold )
        NOTICE([$note = Function_Scan,
                $conn = c,
                $msg  = fmt("Scan Modbus depuis %s : %d codes distincts en %s",
                            src, scan_threshold, scan_window)]);
    }
