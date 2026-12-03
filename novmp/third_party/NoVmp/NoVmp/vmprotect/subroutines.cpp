#include <cstdlib>
#include <cstdio>
// Copyright (C) 2020 Can Boluk
// 
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
// 
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
// 
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
#include "subroutines.hpp"

namespace vmp
{
	// Reduces the given virtualized instruction handler to the base 
	// (AKA Deobfuscation + I/O based Register tracing)
	//
	void reduce_chunk( vm_state* vstate, instruction_stream& is, const std::vector<std::pair<rkey_block*, rkey_value>>& parameters, bool has_next )
	{
		for ( auto& parameter_pair : parameters )
		{
			rkey_block* block = parameter_pair.first;

			int i_0 = 0;
			for ( auto& ins : is.stream )
			{
				if ( ins.second.address == block->block_start.second )
				{
					i_0 = ins.first;
					break;
				}
			}

			int i_1 = 0;
			for ( auto& ins : is.stream )
			{
				if ( ins.second.address == block->block_end.second )
				{
					i_1 = ins.first;
					break;
				}
			}

			// Strip all of the decryption block
			is.stream.erase( std::remove_if( is.stream.begin(), is.stream.end(), [ & ] ( auto& p )
			{
				return i_0 <= p.first && p.first <= i_1;
			} ), is.stream.end() );

			// Append fake instruction
			vtil::amd64::instruction ins;
			ins.address = -1;
			ins.id = X86_INS_INVALID;
			ins.mnemonic = "loadc";
			ins.operand_string = vtil::amd64::name( block->output_register );
			ins.operand_string += ", " + std::to_string( parameter_pair.second.u64 );
			ins.regs_write.insert( block->output_register );

			ins.operands.resize( 2 );
			ins.eflags = 0;
			ins.operands[ 0 ].type = X86_OP_REG;
			ins.operands[ 0 ].reg = block->output_register;
			ins.operands[ 0 ].access = CS_AC_WRITE;
			ins.operands[ 0 ].size = block->output_size;

			ins.operands[ 1 ].type = X86_OP_IMM;
			ins.operands[ 1 ].imm = parameter_pair.second.u64;
			ins.operands[ 1 ].size = block->output_size;
			is.stream.push_back( { i_1, ins } );

			// Normalize the stream
			is.normalize();
		};

		// Trace all changes to RSP and VSP
		//
		// vmp-fusion: as extended registers, the way the reads and writes below are keyed (on x86, EBP / ESP
		// extend to RBP / RSP: keyed by their own names, the writes to VSP were not seen and LEA VSP, [VSP + 4] was
		// dropped as dead code)
		const x86_reg nsp = vtil::amd64::registers.extend( vmp::REG_NSP );
		std::map<x86_reg, bool> traced = {};
		traced[ nsp ] = true;
		traced[ vtil::amd64::registers.extend( vstate->reg_vsp ) ] = true;

		// If JA is present, always take the branch
		//
		int ja_i = is.next( X86_INS_JA, { X86_OP_IMM } );
		if ( ja_i != -1 )
			is.stream.resize( ja_i );

		// Trace the instruction from the end of the control flow
		//
		instruction_stream is_reduced = {};
		for ( int i = is.stream.size() - 1; i >= 0; i-- )
		{
			auto& ins = is[ i ];

			// Skip if we hit the xor block preceding the decryption rkb
			//
			if ( has_next &&
				 ins.id > parameters.back().first->block_start.first&&
				 ins.is( X86_INS_XOR, { X86_OP_MEM, X86_OP_REG } ) &&
				 ins.operands[ 0 ].mem.base == vmp::REG_NSP &&
				 vtil::amd64::registers.extend( ins.operands[ 1 ].reg ) == vtil::amd64::registers.extend( parameters.back().first->output_register ) )
			{
				continue;
			}
			// Blacklist certain instructions as they
			// mess up with our vtil::amd64::registers.extend logic or FLAGS
			//
			if ( ins.id == X86_INS_CQO ||
				 ins.id == X86_INS_CWD ||
				 ins.id == X86_INS_CBW ||
				 ins.id == X86_INS_CWDE ||
				 ins.id == X86_INS_CDQ ||
				 ins.id == X86_INS_CDQE ||
				 ins.id == X86_INS_LAHF ||
				 ins.id == X86_INS_TEST ||
				 ins.id == X86_INS_CMP )
			{
				continue;
			}
			// Self references are always logged
			//
			if ( vmp::is_self_ref( ins, vstate->img->get_real_image_base() ) )
			{
				// Do not trace till the ADD of the jump destination calculation though
				//
				is_reduced.stream.push_back( is.stream[ i ] );
				continue;
			}
			// PUSHFQ is always logged
			//
			if ( ins.is( vmp::INS_PUSHF, {} ) )
			{
				// Nothing to trace
				//
				is_reduced.stream.push_back( is.stream[ i ] );
				continue;
			}

			// Check whether the register is read / written to by this instruction
			// (Non-implicit operand-invoked R/W only)
			//
			std::map<x86_reg, bool> reads;
			std::map<x86_reg, bool> writes;
			uint64_t mem_read = false;
			uint64_t mem_write = false;
			uint32_t eflags_write = ins.eflags;

			for ( auto& op : ins.operands )
			{
				if ( op.type == X86_OP_REG )
				{
					if ( op.access & CS_AC_READ )
						reads[ vtil::amd64::registers.extend( op.reg ) ] = true;
					if ( op.access & CS_AC_WRITE )
						writes[ vtil::amd64::registers.extend( op.reg ) ] = true;
				}
				else if ( op.type == X86_OP_MEM )
				{
					for ( auto reg : {
						op.mem.base,
						op.mem.index } )
					{
						if ( reg != X86_REG_INVALID )
							reads[ vtil::amd64::registers.extend( reg ) ] = true;
					}

					mem_read |= op.access & CS_AC_READ;
					mem_write |= op.access & CS_AC_WRITE;
				}
			}

			// Consider the side effects of the register execution
			// (With the exception of RSP and RFLAGS)
			//
			for ( uint16_t _r : ins.regs_read )
			{
				x86_reg r = vtil::amd64::registers.extend( _r );
				if ( r == X86_REG_EFLAGS || r == nsp ) continue;
				// CPUID:RCX exception
				if ( ins.id == X86_INS_CPUID && r == vmp::REG_NCX ) continue;
				reads[ r ] = true;
			}

			for ( uint16_t _r : ins.regs_write )
			{
				x86_reg r = vtil::amd64::registers.extend( _r );
				if ( r == X86_REG_EFLAGS || r == nsp ) continue;
				writes[ r ] = true;
			}

			// If we write to memory OR a traced register, 
			// all of the registers we read should be traced
			//
			bool should_be_tracked = mem_write;
			for ( auto& p : traced )
			{
				if ( writes[ p.first ] )
					should_be_tracked |= p.second;
			}

			// If instruction is tracked:
			//
			if ( should_be_tracked )
			{
				// Stop tracing the registers we wrote to
				//
				for ( auto& p : writes )
					traced[ p.first ] &= !p.second;

				// Start tracing the registers we read from
				//
				for ( auto& p : reads )
					traced[ p.first ] |= p.second;

				// Log the current instruction
				//
				is_reduced.stream.push_back( is.stream[ i ] );
			}
		}

		// Replace input stream with the reduced stream
		//
		is.stream = is_reduced.stream;
		is.normalize();
	}

	// Deduces the virtual register key from the given instruction stream
	//
	void update_vrk( vm_state* state, const instruction_stream& is )
	{
		// Find new rolling key register
		//
		int i_enc_end = is.next( X86_INS_XOR, { X86_OP_MEM, X86_OP_REG }, [ & ] ( const vtil::amd64::instruction& ins )
		{
			return
				ins.operands[ 0 ].mem.base == vmp::REG_NSP &&
				ins.operands[ 0 ].mem.disp == 0 &&
				ins.operands[ 0 ].mem.index == X86_REG_INVALID &&
				ins.operands[ 0 ].mem.scale == 1;
		} );
		if ( i_enc_end == -1 )
		{
			// vmp-fusion: the key updated in place, as VMProtect 3.0.9 x86 does: XOR r, key (decryption) then
			// XOR key, r (the new key); the key is the register of the second XOR's destination
			for ( int i = 0; i < ( int ) is.stream.size() && i_enc_end == -1; i++ )
			{
				if ( !is[ i ].is( X86_INS_XOR, { X86_OP_REG, X86_OP_REG } ) ) continue;
				x86_reg value = is[ i ].operands[ 0 ].reg, key = is[ i ].operands[ 1 ].reg;
				int j = is.next( X86_INS_XOR, { X86_OP_REG, X86_OP_REG }, [ & ] ( const vtil::amd64::instruction& ins )
				{
					return ins.operands[ 0 ].reg == key && ins.operands[ 1 ].reg == value;
				}, i + 1 );
				if ( j != -1 )
				{
					state->reg_vrk = key;
					return;
				}
			}
		}
		fassert( i_enc_end != -1 );
		int i_pop = is.next( X86_INS_POP, { X86_OP_REG }, i_enc_end );
		fassert( i_pop != -1 );
		state->reg_vrk = is[ i_pop ].operands[ 0 ].reg;
	}

	// Deduces the virtual instruction stream direction from the given instruction stream
	//
	void update_vip_direction( vm_state* state, const instruction_stream& is )
	{
		// Define the filters based on the way VIP stream is read
		//
		auto fwd_filter = [ & ] ( const vtil::amd64::instruction& ins )
		{
			// Type #1:
			// [ add rbp, 4 ]
			//
			if ( ins.is( X86_INS_ADD, { X86_OP_REG, X86_OP_IMM } ) )
			{
				return ins.operands[ 0 ].reg == state->reg_vip &&
					ins.operands[ 1 ].imm == 4;;
			}
			// Type #2:
			// [ lea rbp, [rbp+4] ]
			//
			else if ( ins.is( X86_INS_LEA, { X86_OP_REG, X86_OP_MEM } ) )
			{
				return
					ins.operands[ 0 ].reg == state->reg_vip &&
					ins.operands[ 1 ].mem.disp == 4 &&
					ins.operands[ 1 ].mem.scale == 1 &&
					ins.operands[ 1 ].mem.base == state->reg_vip &&
					ins.operands[ 1 ].mem.index == X86_REG_INVALID;
			}
			return false;
		};
		auto bwd_filter = [ & ] ( const vtil::amd64::instruction& ins )
		{
			// Type #1:
			// [ sub rbp, 4 ]
			//
			if ( ins.is( X86_INS_SUB, { X86_OP_REG, X86_OP_IMM } ) )
			{
				return ins.operands[ 0 ].reg == state->reg_vip &&
					ins.operands[ 1 ].imm == 4;
			}
			// Type #2:
			// [ lea rbp, [rbp-4] ]
			//
			else if ( ins.is( X86_INS_LEA, { X86_OP_REG, X86_OP_MEM } ) )
			{
				return
					ins.operands[ 0 ].reg == state->reg_vip &&
					ins.operands[ 1 ].mem.disp == -4 &&
					ins.operands[ 1 ].mem.scale == 1 &&
					ins.operands[ 1 ].mem.base == state->reg_vip &&
					ins.operands[ 1 ].mem.index == X86_REG_INVALID;
			}
			return false;
		};

		// Find the first instances for both where possible
		//
		auto i_fwd = is.next( fwd_filter );
		auto i_bwd = is.next( bwd_filter );

		// Deduct the way instruction stream is iterated
		//
		if ( i_fwd == -1 && i_bwd != -1 ) state->dir_vip = -1;
		else if ( i_fwd != -1 && i_bwd == -1 ) state->dir_vip = +1;
		else if ( i_fwd != -1 && i_bwd != -1 ) state->dir_vip = i_fwd > i_bwd ? -1 : +1;
		else unreachable();
	}

	// Finds the self-reference point from the given instruction stream if relevant
	//
	std::optional<uint64_t> find_self_ref( vm_state* state, const instruction_stream& is, int index )
	{
		// Find the first LEA r64, [$]
		//
		const uint64_t image_base = state->img->get_real_image_base();
		int i_ref_self = is.next( [ & ] ( const vtil::amd64::instruction& ins )
		{
			return vmp::is_self_ref( ins, image_base );
		}, index );
		if ( i_ref_self == -1 ) return {};
		else return { is[ i_ref_self ].address };
	}

	// Parses VMENTER subroutine and extracts the vm information, entry point of the
	// virtualized routine, rolling key 0 value, and describes the push order of registers.
	// - Pushing reloc at last is left to the caller.
	//
	std::pair<std::vector<vtil::operand>, vtil::vip_t> parse_vmenter( vm_state* vstate, uint32_t rva_ep )
	{
		// Unroll the stream
		//
		auto is = deobfuscate( vstate->img, rva_ep );

		// Instruction stream should start with a 32 bit constant being pushed which is the 
		// encrypted offset to the beginning of the virtual instruction stream
		//
		fassert( is[ 0 ].is( X86_INS_PUSH, { X86_OP_IMM } ) );
		uint32_t vip_offset_encrypted = is[ 0 ].operands[ 0 ].imm;

		// Resolve the stack composition
		//
		x86_reg reg_reloc_delta;
		std::vector<vtil::operand> stack =
		{
			{ vip_offset_encrypted, vmp::native_bits },
		{ vstate->img->get_real_image_base() + is[ 0 ].address + is[ 0 ].bytes.size() + 5, vmp::native_bits }
		};

		// Fathom: dump the deobfuscated VMENTER stream to understand a VMProtect version
		// whose context save sequence differs (NOVMP_DEBUG_VMENTER=1)
		const bool dbg_vmenter = std::getenv( "NOVMP_DEBUG_VMENTER" ) != nullptr;
		if ( dbg_vmenter )
		{
			std::printf( "[vmenter %08x] deobfuscated stream (%zu):\n", rva_ep, is.stream.size() );
			for ( size_t j = 0; j < is.stream.size() && j < 96; j++ )
				std::printf( "  [%2zu] %s\n", j, is[ j ].to_string().c_str() );
		}

		// Fathom: VMProtect 3.0 - 3.5 saves the whole context with a clean run of PUSH r / PUSHF,
		// terminated by the load of the relocation delta (MOV r32, imm32 / MOVABS r64, imm64), giving
		// a fixed stack of (8 or 16) + 2 slots. From 3.6 on (3.6 - 3.11) the context is saved by a mix
		// of PUSH r and MOV [RSP + off], r (so not all registers are pushed), the relocation delta is
		// no longer loaded there, and the self-reference is a LEA of an absolute address instead of a
		// MOV r, imm: the push run no longer describes the context. Detect that and report it, instead
		// of asserting deep in the lifter on a wrong stack. (See Fathom's novmp/README.md.)
		const bool is_context_store = [ & ]
		{
			for ( auto& [ _, ins ] : is.stream )
				if ( ins.is( X86_INS_MOV, { X86_OP_MEM, X86_OP_REG } ) &&
					 ins.operands[ 0 ].mem.base == vmp::REG_NSP &&
					 ins.operands[ 0 ].mem.index == X86_REG_INVALID )
					return true;
			return false;
		}();

		// On x86 the reloc load is a bare "mov r32, imm32", which also matches a junk zeroing such as
		// "mov edi, 0": require the immediate to be an address inside the image (its real or its
		// preferred base). On x64 the reloc load is "movabs r64, imm64", unambiguous, kept as-is.
		const uint64_t image_size = vstate->img->get_nt_headers()->optional_header.size_image;
		const uint64_t real_base = vstate->img->get_real_image_base();
		const uint64_t preferred_base = vstate->img->get_mapped_image_base();
		auto is_image_address = [ & ] ( uint64_t value )
		{
			return ( value >= real_base && value < real_base + image_size ) ||
				   ( value >= preferred_base && value < preferred_base + image_size );
		};

		// vmp-fusion: the delta form of the x86 reloc load. VMProtect also loads the relocation delta as
		// "mov r32, 0" whose immediate carries a base relocation (the loader adds the delta to it): the 3.0.9
		// devirtualizeme32 sample does, and the image-address rule alone took the run of pushes past it into
		// the first handler ("12 context slots, expected 10"). The immediate (the last 4 bytes of the
		// instruction) covered by a HIGHLOW fixup identifies it as surely as an image address does.
		auto has_base_reloc = [ & ] ( uint32_t rva )
		{
			auto& dir = vstate->img->get_nt_headers()->optional_header.data_directories.basereloc_directory;
			if ( !dir.present() ) return false;
			const uint8_t* p = vstate->img->rva_to_ptr<uint8_t>( dir.rva );
			if ( !p ) return false;
			for ( uint32_t off = 0; off + 8 <= dir.size; )
			{
				uint32_t page = *( const uint32_t* ) ( p + off ), block = *( const uint32_t* ) ( p + off + 4 );
				if ( block < 8 ) break;
				if ( rva >= page && rva < page + 0x1000 )
					for ( uint32_t k = 8; k + 2 <= block; k += 2 )
					{
						uint16_t e = *( const uint16_t* ) ( p + off + k );
						if ( ( e >> 12 ) && page + ( e & 0xFFF ) == rva ) return true;
					}
				off += block;
			}
			return false;
		};
		auto is_x86_reloc_imm = [ & ] ( const vtil::amd64::instruction& ins )
		{
			return is_image_address( ( uint64_t ) ins.operands[ 1 ].imm ) ||
				   has_base_reloc( uint32_t( ins.address + ins.bytes.size() - 4 ) );
		};

		int i_reloc = -1;
		for ( int i = 0; i < ( int ) is.stream.size(); i++ )
		{
			// If PUSH R
			if ( is[ i ].is( X86_INS_PUSH, { X86_OP_REG } ) )
				stack.push_back( is[ i ].operands[ 0 ].reg );
			// If PUSHF
			if ( is[ i ].is( vmp::INS_PUSHF, {} ) )
				stack.push_back( vtil::REG_FLAGS );

			// End of pushed registers: the relocation delta load (on x86, an immediate inside the image or
			// carrying a base relocation)
			if ( vmp::is_reloc_load( is[ i ] ) && ( !vmp::native_x86 || is_x86_reloc_imm( is[ i ] ) ) )
			{
				reg_reloc_delta = is[ i ].operands[ 0 ].reg;
				i_reloc = i;
				is.erase( i - 1 );
				break;
			}
		}

		if ( i_reloc == -1 || stack.size() != ( ( vmp::native_x86 ? 8u : 16u ) + 2u ) )
		{
			vtil::logger::error( is_context_store
				   ? "VMProtect 3.6 - 3.11 VM entry (context saved by a mix of push and mov, "
					 "self-reference by lea): NoVmp supports VMProtect 3.0 - 3.5. Run with "
					 "NOVMP_DEBUG_VMENTER=1 to dump the VM entry."
				   : "Unexpected VM entry layout (%u context slots, expected %u). Run with "
					 "NOVMP_DEBUG_VMENTER=1 to dump the VM entry.",
				   ( unsigned ) stack.size(), ( vmp::native_x86 ? 8u : 16u ) + 2u );
		}

		// Resolve the stack composition
		//
		uint32_t ep_vip_offset = stack.size() * vmp::native_size;

		// Resolve the register mapped to be VSP
		//
		int i_save_registers_id = 0;
		while ( true )
		{
			// Find the first MOV r64, RSP
			//
			i_save_registers_id = is.next( X86_INS_MOV, { X86_OP_REG, X86_OP_REG }, [ & ] ( const vtil::amd64::instruction& ins )
			{
				return ins.operands[ 1 ].reg == vmp::REG_NSP;
			}, i_save_registers_id );
			fassert( i_save_registers_id != -1 );
			vstate->reg_vsp = is[ i_save_registers_id ].operands[ 0 ].reg;

			// Check for any false positives
			//
			auto [vsp_ss, vsp_dep] = is.trace( vstate->reg_vsp, is.stream.size() - 1 );
			if ( vsp_ss.stream.size() != 1 ||
				 vsp_ss[ 0 ].address != is[ i_save_registers_id ].address )
			{
				i_save_registers_id++;
				continue;
			}
			break;
		}

		// Find the first stack access
		//
		int i_load_vip_id = is.next( X86_INS_MOV, { X86_OP_REG, X86_OP_MEM }, [ & ] ( const vtil::amd64::instruction& ins )
		{
			return
				ins.operands[ 1 ].mem.base == vmp::REG_NSP &&
				ins.operands[ 1 ].mem.disp == ep_vip_offset;
		} );
		fassert( i_load_vip_id != -1 );
		vstate->reg_vip = is[ i_load_vip_id ].operands[ 0 ].reg;

		// Find the first ADD r, x or LEA r, [r+x]
		//
		auto vip_d_epi_filter = [ & ] ( const vtil::amd64::instruction& ins )
		{
			if ( ins.is( X86_INS_ADD, { X86_OP_REG, X86_OP_REG } ) )
			{
				return ins.operands[ 0 ].reg == vstate->reg_vip &&
					ins.operands[ 1 ].reg == reg_reloc_delta;
			}
			else if ( ins.is( X86_INS_LEA, { X86_OP_REG, X86_OP_MEM } ) )
			{
				return ins.operands[ 0 ].reg == vstate->reg_vip &&
					ins.operands[ 1 ].mem.disp == 0 &&
					ins.operands[ 1 ].mem.scale == 1 &&
					( ( ins.operands[ 1 ].mem.base == reg_reloc_delta &&
					  ins.operands[ 1 ].mem.index == vstate->reg_vip ) ||
					  ( ins.operands[ 1 ].mem.index == reg_reloc_delta &&
					  ins.operands[ 1 ].mem.base == vstate->reg_vip ) );
			}
			return false;
		};
		int i_add_base_id = is.next( vip_d_epi_filter, i_load_vip_id );
		fassert( i_add_base_id != -1 );

		// Extract the VIP decryption code and wrap with a lambda
		//
		auto [vip_dec_ss, vip_dec_ss_dep] = is.trace(
			vstate->reg_vip,
			i_add_base_id - 1,
			i_load_vip_id + 1
		);
		fassert( vip_dec_ss_dep.empty() );

		// Cleanup the stream again
		//
		is.erase( i_add_base_id );

		// Decrypt the VIP entry point
		//
		std::vector raw_stream = vip_dec_ss.to_raw();
		std::vector<uint8_t, mem::rwx_allocator<uint8_t>> exec_stream = { raw_stream.begin(), raw_stream.end() };
		exec_stream.push_back( 0xC3 );
		emulator emu = {};
		emu.set( vstate->reg_vip, vip_offset_encrypted );
		emu.invoke( exec_stream.data() );
		const uint64_t default_image_base = vmp::default_vip_base;
		uint32_t rva_vip0 = emu.get( vstate->reg_vip ) + default_image_base - vstate->img->get_real_image_base();

		// Find our reference point
		//
		auto ref_point = find_self_ref( vstate, is );
		fassert( ref_point.has_value() );

		// Update VIP direction
		//
		update_vip_direction( vstate, is );

		// Update rolling key register
		//
		update_vrk( vstate, is );

		// Find the first decryption block
		//
		auto [i_rkeyb, rkeyb] = extract_next_rkey_block( vstate, is );
		fassert( i_rkeyb != -1 );

		// Skip to next handler
		//
		vstate->next( rkeyb, rva_vip0, ref_point.value() );

		// Return the content pushed on stack in order
		//
		return { stack, rva_vip0 };
	}

	// Parses the VMEXIT subroutine and extracts the order registers are pop'd from the stack.
	//
	std::vector<vtil::operand> parse_vmexit( vm_state* vstate, const instruction_stream& is )
	{
		// Resolve popped registers
		//
		std::vector<vtil::operand> stack;
		for ( int i = 0;; i++ )
		{
			// If POP R64
			if ( is[ i ].is( X86_INS_POP, { X86_OP_REG } ) )
				stack.push_back( is[ i ].operands[ 0 ].reg );
			// If POPFW
			if ( is[ i ].is( vmp::INS_POPF, {} ) )
				stack.push_back( vtil::REG_FLAGS );
			// End of pushed registers, reset stream
			if ( is[ i ].is( X86_INS_RET, {} ) )
				return stack;
		}
		unreachable();
	}

	// Parses swapping vm of context/registers, returns newly extracted rkey blocks
	//
	std::vector<rkey_block> parse_vmswap( vm_state* vstate, instruction_stream& is, instruction_stream& prefix_out )
	{
		// #################################################
		// All of the constant VM registers will be mutated
		// - [VIP => VSP => VRK] in order
		// #################################################

		// Make sure this instruction stream abides by our current pattern
		//
		auto& ins_read_vsp = is[ 0 ];
		if ( ins_read_vsp.is( X86_INS_MOV, { X86_OP_REG, X86_OP_MEM } ) )
		{
			x86_reg vip_from = ins_read_vsp.operands[ 0 ].reg;

			// Find the mutation end point
			//
			int i_mut_end = is.next( [ ] ( const vtil::amd64::instruction& ins ) { return vmp::is_reloc_load( ins ); } );
			if ( i_mut_end != -1 )
			{
				// Map all registers and resolve their final value
				//
				std::map<x86_reg, std::pair<int, x86_reg>> register_mappings;
				for ( int i = 0; i < X86_REG_ENDING; i++ )
				{
					x86_reg r = vtil::amd64::registers.extend( ( x86_reg ) i );
					register_mappings[ r ] = { 0, r };
				}

				for ( int i = 1; i < i_mut_end; i++ )
				{
					auto& ins = is[ i ];

					// Make sure it matches our instruction type and extract registers
					//
					if ( ins.operands.size() != 2 ) continue;
					if ( ins.operands[ 0 ].size != vmp::native_size ) continue;

					if ( ins.is( X86_INS_MOV, { X86_OP_REG, X86_OP_REG } ) )
					{
						x86_reg r1 = ins.operands[ 0 ].reg;
						x86_reg r2 = ins.operands[ 1 ].reg;
						register_mappings[ r1 ] = { i, register_mappings[ r2 ].second };
					}
					else if ( ins.is( X86_INS_XCHG, { X86_OP_REG, X86_OP_REG } ) )
					{
						x86_reg r1 = ins.operands[ 0 ].reg;
						x86_reg r2 = ins.operands[ 1 ].reg;
						std::swap( register_mappings[ r1 ].second, register_mappings[ r2 ].second );
						register_mappings[ r1 ].first = i;
						register_mappings[ r2 ].first = i;
					}
				}

				// Resolve all inheritance
				//
				auto inherits_from = [ & ] ( x86_reg reg )
				{
					std::vector<std::pair<int, x86_reg>> inheritance;

					for ( auto& pair : register_mappings )
					{
						if ( pair.second.first != 0 &&
							 pair.second.second == reg )
							inheritance.push_back( { pair.second.first, pair.first } );
					}

					std::sort( inheritance.begin(), inheritance.end() );
					return inheritance;
				};

				// Assert the pattern is abided by and map the new registers
				//
				auto vip_inh = inherits_from( vip_from );
				auto vsp_inh = inherits_from( vstate->reg_vsp );
				if ( vip_inh.size() == 1 ) vip_inh.insert( vip_inh.begin(), { 0, vip_from } );
				fassert( vip_inh.size() >= 2 );

				// Reduce the chunk before mutating the VM parameters
				//
				int pfx_end = vip_inh[ 0 ].first;
				if ( vsp_inh.size() ) pfx_end = std::max( pfx_end, vsp_inh.back().first );
				if ( pfx_end == 0 && vip_inh.size() >= 2 ) pfx_end = vip_inh[ 1 ].first;

				prefix_out.stream = { is.stream.begin(), is.stream.begin() + pfx_end };
				reduce_chunk( vstate, prefix_out, {}, false );

				// Strip any assigning pre-mutation
				//
				for ( int i = prefix_out.size() - 1; i >= 0; i-- )
				{
					if ( prefix_out[ i ].is( X86_INS_MOV, { X86_OP_REG, X86_OP_REG } ) ||
						 prefix_out[ i ].is( X86_INS_XCHG, { X86_OP_REG, X86_OP_REG } ) )
						prefix_out.stream.erase( prefix_out.stream.begin() + i );
				}

				// Assign the new registers
				//
				vstate->reg_vip = vip_inh[ 0 ].second;
				vstate->reg_vsp = vsp_inh.empty() ? vstate->reg_vsp : vsp_inh.back().second;
				vstate->reg_vrk = vip_inh[ 1 ].second;

				// Update instruction stream direction
				update_vip_direction( vstate, is );

				// Erase all instruction prior to the mutation so the 
				// IL conversion does not get confused
				//
				is.erase( i_mut_end );
			}
		}

		return extract_rkey_blocks( vstate, is );
	}
};
