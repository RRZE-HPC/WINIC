#ifndef BENCHMARK_GENERATOR_H
#define BENCHMARK_GENERATOR_H

#include "AssemblyFile.h"
#include "ErrorCode.h"
#include "Globals.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCRegister.h"
#include <cstdint>
#include <list>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace llvm {
class MCInstrDesc;
class MCRegisterClass;
} // namespace llvm

namespace winic {

/**
 * \brief Generates all possible latency measurements for an instructions.
 * \param Opcode Opcode of the instruction.
 * \return Vector of LatMeasurement objects.
 */
std::vector<LatMeasurement> genLatMeasurements(unsigned Opcode);

/**
 * \brief Generates a benchmark based on the list of latency measurements.
 * \param Measurements List of instructions, will be written to the loop in the given order using
 * the same registers on the useOps and defOps.
 * \param TargetInstrCount Pointer to the target number of instructions. Gets updated to the actual
 * number of instructions generated IGNORING unrolling
 * \param UnrollCounts For each number n in this list, generate a function with the loop body
 * unrolled n times.
 * \param FunctionNames Names for the functions generated for each element in UnrollCounts.

 * \param UsedRegisters Set of registers to avoid using (optional).
 * \return Pair of ErrorCode and generated AssemblyFile.
 */
std::pair<ErrorCode, AssemblyFile>
genLatBenchmark(const std::vector<LatMeasurement> &Measurements, unsigned *TargetInstrCount,
                std::vector<unsigned> UnrollCounts, std::vector<std::string> FunctionNames,
                std::set<MCRegister> UsedRegisters, initType RegInitValue, long Immediate = 7);

/**
 * \brief Generates a throughput benchmark for a given opcode.
 * \param Opcode The opcode to benchmark.
 * \param TargetInstrCount Pointer to the target number of instructions. Gets updated to the actual
 * number of instructions generated IGNORING unrolling
 * \param UnrollCounts For each number n in this list, generate a function with the loop body
 * unrolled n times.
 * \param FunctionNames Names for the functions generated for each element in UnrollCounts.
 * \param UsedRegisters Set of registers to avoid using.
 * \param HelperConstraints Constraints for the helper instruction.
 * \param HelperOpcode Opcode of the helper instruction.
 * \param RegInitValue Value to initialize registers with.
 * \return Pair of ErrorCode and generated AssemblyFile.
 */
std::pair<ErrorCode, AssemblyFile>
genTPBenchmark(unsigned Opcode, unsigned *TargetInstrCount, std::vector<unsigned> UnrollCounts,
               std::vector<std::string> FunctionNames, std::set<MCRegister> UsedRegisters,
               std::map<unsigned, MCRegister> HelperConstraints, unsigned HelperOpcode,
               initType RegInitValue, long Immediate);

/**
 * \brief Generates the inner loop for a throughput measurement.
 *
 * Does not introduce dependencies between the instructions, but does not account for possible
 * implicit dependencies.
 *
 * \param Opcodes Sequence of instructions to generate.
 * \param ConstraintsVector Constraints for each instruction.
 * \param TargetInstrCount How often to generate the sequence. May generate less if not enough
 * registers are available to generate all instructions without introducing dependencies.
 * \param UsedRegisters A register blacklist (will be updated).
 * \return Pair of ErrorCode and list of generated MCInst instructions.
 */
std::pair<ErrorCode, std::vector<MCInst>>
genTPLoop(std::vector<unsigned> Opcodes,
          std::vector<std::map<unsigned, MCRegister>> ConstraintsVector, unsigned TargetInstrCount,
          std::set<MCRegister> &UsedRegisters, long Immediate);

/**
 * \brief Generates a constraint (operand -> Register) to make an instruction use/def a specific
 * register.
 *
 * \param Opcode The opcode to analyze.
 * \param Type "use" or "def" to specify operand type.
 * \param RequiredRegister The register required for the operand.
 * \return Tuple of ErrorCode and operand number. Returns SUCCESS and -1 if the instruction
 * defs/uses the register implicitly. Returns Error if no operand can use/def the register.
 */
std::tuple<ErrorCode, int>
whichOperandCanUse(unsigned Opcode, std::string Type, MCRegister RequiredRegister);

/**
 * \brief Generates an instruction for a given opcode and constraints.
 *
 * This function takes an opcode and generates a valid MCInst. Adds registers used to UsedRegisters.
 * Remember to add implicit uses/defs of normal registers to UsedRegisters before calling this,
 * otherwise they may be used for other operands and introduce unwanted dependencies.
 *
 * \param Opcode Opcode of the instruction.
 * \param Constraints A map of fixed registers to use.
 * \param Immediate The immediate value to be used if needed
 * \param UsedRegisters A blacklist of registers not to be used. Gets updated. If the Constraints
 * demand for a register to be used this will be overridden.
 * \return Pair of ErrorCode and generated MCInst instruction.
 */
std::pair<ErrorCode, MCInst>
genInst(unsigned Opcode, std::map<unsigned, MCRegister> Constraints,
        std::set<MCRegister> &UsedRegisters, unsigned Immediate, unsigned MemDisplacement);

/**
 * \brief Finds the supermost register for a given register.
 * \param Reg The register to analyze.
 * \return Pair of ErrorCode and the supermost MCRegister.
 */
std::pair<ErrorCode, MCRegister> getSupermostRegister(MCRegister Reg);

/**
 * \brief Finds a free register in the given register class.
 * \param RegClass The register class to search.
 * \param UsedRegisters Set of registers to avoid using.
 * \return Pair of ErrorCode and a free MCRegister.
 */
std::pair<ErrorCode, MCRegister>
getFreeRegisterInClass(const MCRegisterClass &RegClass, std::set<MCRegister> UsedRegisters);

/**
 * \brief Finds a free register in the register class with the given ID.
 * \param RegClassID The register class ID.
 * \param UsedRegisters Set of registers to avoid using.
 * \return Pair of ErrorCode and a free MCRegister.
 */
std::pair<ErrorCode, MCRegister>
getFreeRegisterInClass(unsigned RegClassID, std::set<MCRegister> UsedRegisters);

/**
 * \brief Returns a list of dependencies between two instructions, taking into account implicit and
 * explicit defs/uses and memory locations. This does ONLY check if the memory offsets
 * are identical, however it does not check if accessed memory overlaps or if the base registers,
 * index registers etc. are really different.
 * \param Inst1 The first instruction.
 * \param Inst2 The second instruction.
 * \return List of DependencyType objects.
 */
std::list<DependencyType> getDependencies(MCInst Inst1, MCInst Inst2);

/**
 * \brief Finds all memory access base register.
 * \param Instructions Instructions to search for base registers in.
 * \return Set with all memory base registers.
 */
std::set<MCRegister> getMemBaseRegs(std::vector<MCInst> Instructions);

/**
 * \brief Generates code to save a register.
 * \param Reg The register to save.
 * \return Pair of ErrorCode and assembly code string.
 */
std::pair<ErrorCode, std::string> genSaveRegister(MCRegister Reg);

/**
 * \brief Generates code to restore a register.
 * \param Reg The register to restore.
 * \return Pair of ErrorCode and assembly code string.
 */
std::pair<ErrorCode, std::string> genRestoreRegister(MCRegister Reg);

std::string genRegInitCode(std::vector<MCInst> Instructions, initType RegInitValue);

/**
 * \brief Generates initialization code for a register.
 * \param Reg The register to initialize.
 * \param Value The value to initialize the register with, current maximum 15.
 * \return Assembly code string for register initialization or empty string on error.
 */
std::string genSetRegister(MCRegister Reg, initType Value);

/**
 * \brief Checks if an instruction is valid for benchmarking.
 * \param Opcode The opcode of the instruction.
 * \return ErrorCode indicating validity.
 */
ErrorCode isValid(unsigned Opcode);

} // namespace winic

#endif // BENCHMARK_GENERATOR
