"""Exercise production command guards with hardware and storage replaced by local fixtures."""
import unittest
from pathlib import Path

from native_test import function, run_c

SRC = Path(__file__).resolve().parents[2] / 'firmware/application/src'


class CommandGuards(unittest.TestCase):
    def test_frame_bounds(self):
        commands = (SRC / 'app_cmd.c').read_text()
        seos = (SRC / 'rfid/nfctag/hf/nfc_seos.c').read_text()
        processors = ['set_ble_pairing_enable', 'mf1_set_gen1a_mode', 'mf1_set_gen2_mode',
                      'mf1_set_block_anti_coll_mode', 'seos_write_emu_data', 'mf0_ntag_read_emu_page_data']
        code = [function(commands, 'cmd_processor_' + name) for name in processors]
        fixture = (SRC.parents[2] / 'resource/tools/tests/command_guards.c').read_text()
        run_c(fixture.replace('/* PROCESSORS */', '\n'.join([*code, function(seos, 'seos_next_tlv')])))

    def test_lf_setter_rollback(self):
        commands = (SRC / 'app_cmd.c').read_text()
        header = (SRC / 'rfid/nfctag/lf/lf_tag_em.h').read_text()
        sizes = [line for line in header.splitlines() if line.startswith('#define LF_') and '_TAG_ID_SIZE' in line]
        setters = ['em410x', 'hidprox', 'ioprox', 'idteck', 'viking', 'pac', 'jablotron', 'paradox', 'indala', 'pyramid']
        code = [function(commands, 'get_active_em410x_type'), function(commands, 'set_lf_emu_id')]
        code.extend(function(commands, 'cmd_processor_' + name + '_set_emu_id') for name in setters)
        fixture = (SRC.parents[2] / 'resource/tools/tests/lf_setter.c').read_text()
        run_c(fixture.replace('/* SETTERS */', '\n'.join([*sizes, *code])))

    def test_allocation_failures(self):
        protocols = SRC / 'rfid/nfctag/lf/protocols'
        names = ['indala', 'idteck', 'hidprox_codec', 'jablotron', 'wiegand_card',
                 'em410x_16', 'em410x_32', 'em410x_64']
        code = [function((protocols / (name.split('_')[0] + '.c')).read_text(), name + '_alloc')
                for name in names]
        fixture = (SRC.parents[2] / 'resource/tools/tests/codec_alloc.c').read_text()
        run_c(fixture.replace('/* ALLOCATORS */', '\n'.join(code)))
