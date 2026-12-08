#include "WINIC.h"

#include "AssemblyFile.h"
#include "BenchmarkGenerator.h"
#include "BenchmarkRunner.h"
#include "CLI11.hpp"
#include "CustomDebug.h"
#include "ErrorCode.h"
#include "Globals.h"
#include "IOSystem.h"
#include "LLVMDebug.h"
#include "LLVMEnvironment.h"
#include "version.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/CodeGen/TargetRegisterInfo.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/MC/MCInstrInfo.h"
#include "llvm/MC/MCRegister.h"
#include "llvm/MC/MCSubtargetInfo.h"
#include "llvm/Target/TargetMachine.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <regex>
#include <sstream>
#include <string>
#include <sys/mman.h>
#include <sys/poll.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace llvm {
class MCInstrDesc;
} // namespace llvm

#ifndef WINIC_CLANG_PATH
#define WINIC_CLANG_PATH "usr/bin/clang"
#endif

namespace {
double clockFrequency;
unsigned nRuns;          // number of repititions for each benchmark
unsigned loopIterations; // number of iterations of the benchmarking kernel loop
unsigned targetLoopBodySize;
bool showProgress;
bool outputASM;
bool runInSubprocess;
double maxCyclesPerInstruction;
bool useLoopOverheadCorrection;
unsigned unrollFactor;
std::unique_ptr<winic::BenchmarkRunner> benchmarkRunner;

static bool isUnsignedInt(std::string String) {
    for (char c : String)
        if (!std::isdigit(c)) return false;
    return true;
}

static std::string generateTimestamp() {
    // Get current time
    auto now = std::chrono::system_clock::now();
    std::time_t nowC = std::chrono::system_clock::to_time_t(now);

    // Format time
    std::ostringstream ss;
    ss << std::put_time(std::localtime(&nowC), "%Y-%m-%d_%H-%M-%S");
    return ss.str();
}

unsigned lastLineLength = 0;

// supply tuples of (name, current, total), first one is used for progress bar
void displayProgress(std::vector<std::tuple<std::string, size_t, size_t>> Progresses,
                     std::string Message) {
    if (!showProgress) return;
    if (Progresses.size() == 0) return;

    // print bar
    int barWidth = 30;
    auto [firstProgressName, firstProgress, firstTotal] = Progresses.at(0);
    float ratio = (float)firstProgress / (float)firstTotal;
    int pos = barWidth * ratio;
    std::ostringstream line;
    line << "\r[";
    for (int i = 0; i < barWidth; ++i) {
        if (i < pos)
            line << "#";
        else if (i == pos)
            line << ">";
        else
            line << " ";
    }
    line << "] " << int(ratio * 100.0) << "% ";

    // print progresses with names
    for (unsigned i = 0; i < Progresses.size(); i++) {
        auto [progressName, progress, total] = Progresses.at(i);
        line << progressName << ": " << progress << "/" << total << " ";
    }
    line << Message;

    // clear line
    std::cout << "\r";
    for (int i = 0; i < lastLineLength; i++)
        std::cout << " ";
    lastLineLength = line.str().size();

    std::cout << line.str() << std::flush;
}

// create ./asm and clear all existing files
void prepAsmDir() {
    namespace fs = std::filesystem;

    std::string asmDir = (fs::current_path() / "asm").string();
    if (!fs::exists(asmDir)) {
        if (!fs::create_directories(asmDir)) {
            std::cerr << "Failed to create directory: " << asmDir << std::endl;
            return;
        }
    }
    for (const auto &entry : fs::directory_iterator(asmDir)) {
        fs::remove_all(entry.path());
    }
}

std::string soPath = "/dev/shm/winic.so";
} // namespace

namespace winic {

ErrorCode killAfterTimeout(pid_t Pid, double Timeout) {
    int status;
    int pidfd = syscall(SYS_pidfd_open, Pid, 0);
    if (pidfd < 0) {
        kill(Pid, SIGKILL);
        waitpid(Pid, &status, 0);
        return E_EXEC;
    }

    ErrorCode ec = SUCCESS;
    pollfd pfd{};
    pfd.fd = pidfd;
    pfd.events = POLLIN;

    // wait for timeout or child exiting
    int result = poll(&pfd, 1, Timeout * 1000);
    if (result == 0) { // timeout reached, kill child
        kill(-Pid, SIGKILL);
        ec = E_TIMEOUT;
    } else if (result < 0) { // poll error
        ec = E_EXEC;
    }

    close(pidfd);
    return ec;
}

std::pair<ErrorCode, std::vector<double>>
measureManualInProcess(std::string SPath, unsigned Runs, unsigned NumInst, unsigned LoopIterations,
                       std::string FunctionName, std::string InitName) {
    dbg(__func__, "SPath: ", SPath, " Runs: ", Runs, " NumInst: ", NumInst,
        " LoopIterations: ", LoopIterations, " FunctionName: ", FunctionName,
        " InitName: ", InitName);
    std::unordered_map<std::string, std::vector<double>> benchResults;
    AssemblyFile assembly;
    assembly.addBenchFunction(FunctionName, "", "", "", InitName, NumInst);

    ErrorCode ec = benchmarkRunner->assembleBenchmark(SPath);
    if (ec != SUCCESS) return {ec, {}};

    std::tie(ec, benchResults) = benchmarkRunner->runBenchmark(assembly, LoopIterations, Runs);
    return {SUCCESS, benchResults[FunctionName]};
}

std::pair<ErrorCode, double>
calculateCycles(double Runtime, double UnrolledRuntime, unsigned NumInst, unsigned LoopIterations,
                bool Throughput) {
    dbg(__func__, "Runtime: ", Runtime, " UnrolledRuntime: ", UnrolledRuntime,
        " NumInst: ", NumInst, " LoopIterations: ", LoopIterations);
    // correct the result using one measurement with NumInst and one with 2*NumInst. This
    // removes overhead of e.g. the loop instructions themselves see README for explanation TODO
    double instRuntime = UnrolledRuntime - Runtime;
    // runtime[usec -> sec] * Frequency[GHz -> Hz] / number of instructions executed
    double cyclesPerInstruction =
        (instRuntime / 1e6) * (clockFrequency * 1e9) / (NumInst * LoopIterations);
    if (instRuntime * 2 > UnrolledRuntime * 1.1) {
        // Execution time increases overproportional when unrolling, which should not happen.
        // This is unlikely to be a good measurement, report an error and let the user measure it
        // manually.
        return {E_UNROLL_ANOMALY, -1};
    }
    // Something strange is happening when measuring latencies. For some chains, e.g. Zen4
    // adc	al, 7
    // adc	cl, 7
    // ...
    // (chain on flags) the latency is smaller than expected (1.93 instead of 2) but increases with
    // unrolling. The loop overhead correction then corrects upwards which is not what was intended
    // but actually gives good results for now.
    // On the other hand for some instructions unrolling slightly decreases throughput e.g. ADC16ri8
    // with helper TEST64rr In those cases the unrolled time should not be used for correction.
    // This is why the following check is only enabled for throughput
    if (Throughput && instRuntime * 2 > UnrolledRuntime) {
        cyclesPerInstruction =
            (Runtime / 1e6) * (clockFrequency * 1e9) / (NumInst * LoopIterations);
    }
    return {SUCCESS, cyclesPerInstruction};
}

std::tuple<ErrorCode, unsigned, std::map<unsigned, MCRegister>>
findTPHelperInstruction(unsigned Opcode, long Immediate) {
    dbg(__func__, "Opcode: ", Opcode, " priorityTPHelper.size(): ", priorityTPHelper.size());
    // first check if this instruction needs a helper
    // generate two instructions and check for dependencies
    std::set<MCRegister> usedRegs;
    auto [ec1, inst1] = genInst(Opcode, {}, usedRegs, Immediate, 0);
    auto [ec2, inst2] = genInst(Opcode, {}, usedRegs, Immediate, 512);
    std::list<DependencyType> dependencies = getDependencies(inst1, inst2);
    if (dependencies.empty()) return {SUCCESS, MAX_UNSIGNED, {}}; // no helper needed
    if (dependencies.size() > 1) {
        dbg(__func__, "multiple dependencies");
        // this instruction has multiple dependencies on itself, this
        // is currently not supported
        return {E_NO_HELPER, MAX_UNSIGNED, {}};
    }

    auto depType = dependencies.front();
    // getDependencies returns only register dependencies
    MCRegister useReg = std::get_if<RegisterOperand>(&depType.useOp)->getRegister();

    // this instruction will always have one dependency on itself. We have to break this by
    // interleaving another instruction. The other instruction has to:
    // 1. be measured already
    // 2. define the used register of the dependency
    // 3. not be dependent on the current instruction

    unsigned helperOpcode = MAX_UNSIGNED;
    std::map<unsigned, MCRegister> helperConstraints;
    // first we try opcodes in the priorityTPHelper list. Those are allowed to be used as helper
    // even if they write not to the register itself but a superregister
    // on Zen4 there is a partial write penalty when writing to just a part of a GPR
    // priorityTPHelper can be used to prevent this from happening
    for (unsigned possibleHelper : priorityTPHelper) {
        TPMeasurement tpRes = throughputDatabase[possibleHelper];
        if (tpRes.ec != SUCCESS) continue;                          // no value
        if (!greaterEqWithTolerance(tpRes.lowerTP, 0.25)) continue; // we dont trust values this low
        for (MCRegister possibleWriteReg : getEnv().getPossibleDefs(possibleHelper)) {
            if (getEnv().TRI->isSuperRegisterEq(useReg, possibleWriteReg)) {
                useReg = possibleWriteReg;
                auto [EC, opIndex] = whichOperandCanUse(possibleHelper, "def", useReg);
                // we checked the instruction is able to define the register
                if (EC != SUCCESS) return {E_UNREACHABLE, MAX_UNSIGNED, {}};
                if (opIndex != -1)
                    helperConstraints.insert({(unsigned)opIndex, useReg});
                else {
                    // whichOperandCanUse returned -1 so the required register is defined
                    // implicitly and we don't need to constrain the helper instruction
                }
                // check 3. generate a pair of instructions to check for unwanted dependencies
                // this will catch implicit dependencies e.g. instruction writes to EFLAGS and
                // helper reads EFLAGS
                // explicit dependencies e.g. ADD16ri can define ax but if it does it also uses
                // ax so it can't be used as helper
                std::set<MCRegister> tmpUsedRegs;
                auto [ec1, inst] = genInst(Opcode, {}, tmpUsedRegs, Immediate, 0);
                auto [ec2, helperInst] =
                    genInst(possibleHelper, helperConstraints, tmpUsedRegs, Immediate, 512);
                if (ec1 != SUCCESS || ec2 != SUCCESS) continue;
                if (!getDependencies(inst, helperInst).empty()) continue;
                helperOpcode = possibleHelper;
                break;
            }
        }
    }
    if (helperOpcode != MAX_UNSIGNED) return {SUCCESS, helperOpcode, helperConstraints};
    dbg(__func__, "no prio helper");
    // the no priorityHelper can be used, try all other instructions now
    for (auto [possibleHelper, res] : throughputDatabase) {
        if (res.ec != SUCCESS) continue;
        if (greaterEqWithTolerance(res.lowerTP, 0.25)) continue;
        std::set<MCRegister> possibleWrites = getEnv().getPossibleDefs(possibleHelper);
        if (possibleWrites.find(useReg) != possibleWrites.end()) {
            auto [EC, opIndex] = whichOperandCanUse(possibleHelper, "def", useReg);
            if (EC != SUCCESS) return {E_UNREACHABLE, MAX_UNSIGNED, {}};
            if (opIndex != -1) helperConstraints.insert({(unsigned)opIndex, useReg});
            std::set<MCRegister> tmpUsedRegs;
            auto [ec1, inst] = genInst(Opcode, {}, tmpUsedRegs, Immediate, 0);
            auto [ec2, helperInst] =
                genInst(possibleHelper, helperConstraints, tmpUsedRegs, Immediate, 32);
            if (ec1 != SUCCESS || ec2 != SUCCESS) continue;
            if (!getDependencies(inst, helperInst).empty()) continue;
            helperOpcode = possibleHelper;
            break;
        }
    }
    if (helperOpcode == MAX_UNSIGNED) return {E_NO_HELPER, MAX_UNSIGNED, {}};
    return {SUCCESS, helperOpcode, helperConstraints};
}

std::tuple<ErrorCode, double, double>
measureThroughput(unsigned Opcode, initType RegInitValue, long Immediate) {
    return runInSubprocess ? measureThroughputInSubprocess(Opcode, RegInitValue, Immediate)
                           : measureThroughputInProcess(Opcode, RegInitValue, Immediate);
}

std::pair<ErrorCode, double>
measureLatency(const std::vector<LatMeasurement> &Measurements, unsigned LoopIterations,
               initType RegInitValue, long Immediate) {
    return runInSubprocess
               ? measureLatencyInSubprocess(Measurements, LoopIterations, RegInitValue, Immediate)
               : measureLatencyInProcess(Measurements, LoopIterations, RegInitValue, Immediate);
}

std::pair<ErrorCode, std::vector<double>>
measureManual(std::string SPath, unsigned Runs, unsigned NumInst, unsigned LoopIterations,
              std::string FunctionName, std::string InitName) {
    return runInSubprocess ? measureManualInSubprocess(SPath, Runs, NumInst, LoopIterations,
                                                       FunctionName, InitName)
                           : measureManualInProcess(SPath, Runs, NumInst, LoopIterations,
                                                    FunctionName, InitName);
}

std::tuple<ErrorCode, double, double>
measureThroughputInProcess(unsigned Opcode, initType RegInitValue, long Immediate) {
    dbg(__func__, "Opcode: ", Opcode);
    // make the generator generate up to targetLoopBodySize instructions, this ensures reasonable
    // runtimes on slow instructions like random value generation or CPUID
    unsigned numInst = targetLoopBodySize;
    AssemblyFile assembly;
    ErrorCode ec;
    std::set<MCRegister> usedRegs;
    std::unordered_map<std::string, std::vector<double>> benchResults;

    auto [ec1, helperOpcode, helperConstraints] = findTPHelperInstruction(Opcode, Immediate);
    if (ec1 != SUCCESS) return {ec1, -1, -1};

    std::vector<unsigned> unrollCounts = {unrollFactor};
    std::vector<std::string> functionNames = {"tp1"};
    if (useLoopOverheadCorrection) {
        unrollCounts = {unrollFactor, unrollFactor * 2};
        functionNames = {"tp1", "tp2"};
    }

    // numInst gets updated to the actual number of instructions generated by genTPBenchmark
    // if no helper is needed helperOpcode is -1 and genTPBenchmark will ignore it
    std::tie(ec, assembly) =
        genTPBenchmark(Opcode, &numInst, unrollCounts, functionNames, usedRegs, helperConstraints,
                       helperOpcode, RegInitValue, Immediate);
    if (ec != SUCCESS) return {ec, -1, -1};

    assembly.setName(getEnv().MCII->getName(Opcode).str());
    ec = benchmarkRunner->assembleBenchmark(assembly);
    if (ec != SUCCESS) return {ec, -1, -1};

    std::tie(ec, benchResults) = benchmarkRunner->runBenchmark(assembly, loopIterations, nRuns);
    if (ec != SUCCESS) return {ec, -1, -1};

    // take minimum of runs (naming convention of functions in genTPBenchmark)
    double time1 = *std::min_element(benchResults["tp1"].begin(), benchResults["tp1"].end());

    // if no loop overhead correction runs, just use time1*2 to simulate no loop overhead
    double time2 = time1 * 2;
    if (useLoopOverheadCorrection)
        time2 = *std::min_element(benchResults["tp2"].begin(), benchResults["tp2"].end());

    auto [EC, correctedTP] =
        calculateCycles(time1, time2, numInst * unrollFactor, loopIterations, true);
    if (EC != SUCCESS) {
        std::string msg =
            str("Anomaly detected when unrolling: time: ", time1, " timeUnrolled: ", time2);
        dbg(__func__, msg);
        throughputOutputMessage[Opcode] += str("\t", msg, "\n");
        return {EC, -1, -1};
    }
    if (helperOpcode != MAX_UNSIGNED) {
        // we did use a helper, this can change the TP
        // TODO change once port distribution is implemented
        throughputOutputMessage[Opcode] +=
            str("\tHelper: ", throughputDatabase[helperOpcode], "\n");
        throughputOutputMessage[Opcode] += str("\tCombined result: ", correctedTP, "\n");

        double tpSamePorts = correctedTP - throughputDatabase[helperOpcode].lowerTP;
        if (tpSamePorts < 1 / 4) {
            throughputOutputMessage[Opcode] +=
                str("\tAssuming instruction and helper use different ports, otherwise TP would be ",
                    tpSamePorts, "\n");
            return {SUCCESS, correctedTP, correctedTP};
        }
        throughputOutputMessage[Opcode] +=
            str("\tNo hints if instruction and helper use same ports, TP can be in range ",
                tpSamePorts, " - ", correctedTP, "\n");
        return {SUCCESS, tpSamePorts, correctedTP};
    }
    return {SUCCESS, correctedTP, correctedTP};
}

std::pair<ErrorCode, double>
measureLatencyInProcess(const std::vector<LatMeasurement> &Measurements, unsigned LoopIterations,
                        initType RegInitValue, long Immediate) {
    dbg(__func__, "Measurements.size(): ", Measurements.size(), " LoopIterations: ", LoopIterations,
        " Immediate: ", Immediate);

    // make the generator generate up to targetLoopBodySize instructions, this ensures reasonable
    // runtimes on slow instructions like random value generation or CPUID
    unsigned instructionCount = targetLoopBodySize;
    ErrorCode ec;
    ErrorCode warning = NO_ERROR_CODE;
    AssemblyFile assembly;
    std::unordered_map<std::string, std::vector<double>> benchResults;

    std::vector<unsigned> unrollCounts = {unrollFactor};
    std::vector<std::string> functionNames = {"lat1"};
    if (useLoopOverheadCorrection) {
        unrollCounts = {unrollFactor, unrollFactor * 2};
        functionNames = {"lat1", "lat2"};
    }

    // numInst gets updated to the actual number of instructions generated by genTPBenchmark
    std::tie(ec, assembly) = genLatBenchmark(Measurements, &instructionCount, unrollCounts,
                                             functionNames, {}, RegInitValue, Immediate);
    if (ec != SUCCESS && ec != W_MULTIPLE_DEPENDENCIES) return {ec, -1};
    if (ec == W_MULTIPLE_DEPENDENCIES) warning = W_MULTIPLE_DEPENDENCIES;

    std::string filenameString = Measurements.front().toFilenameString();
    for (int i = 1; i < Measurements.size(); i++) {
        filenameString = str(filenameString, "_", Measurements.at(i).toFilenameString());
    }
    assembly.setName(filenameString);
    ec = benchmarkRunner->assembleBenchmark(assembly);
    if (ec != SUCCESS) return {ec, -1};

    std::tie(ec, benchResults) = benchmarkRunner->runBenchmark(assembly, LoopIterations, nRuns);
    if (ec != SUCCESS) return {ec, -1};

    // take minimum of runs. "lat" and "lat2" is naming convention defined in
    // runBenchmark()
    double time1 = *std::min_element(benchResults["lat1"].begin(), benchResults["lat1"].end());

    // if no loop overhead correction runs, just use time1*2 to simulate no loop overhead
    double time2 = time1 * 2;
    if (useLoopOverheadCorrection)
        time2 = *std::min_element(benchResults["lat2"].begin(), benchResults["lat2"].end());

    double cycles;
    std::tie(ec, cycles) =
        calculateCycles(time1, time2, instructionCount * unrollFactor, LoopIterations, false);
    cycles *= Measurements.size(); // report a combined result, not per instruction
    if (ec != SUCCESS) {
        std::string chainString = "";
        for (auto m : Measurements) {
            chainString += getEnv().MCII->getName(m.opcode).data();
            chainString += " -> ";
        }
        for (auto time : benchResults["lat1"]) {
            chainString += std::to_string(time) + " ";
        }
        if (useLoopOverheadCorrection) {
            chainString += "unrolled: ";
            for (auto time : benchResults["lat2"]) {
                chainString += std::to_string(time) + " ";
            }
        }
        dbg(__func__, "anomaly detected during measurement: ", chainString.data());
        return {ec, -1};
    }
    if (warning != NO_ERROR_CODE) return {warning, cycles};
    return {SUCCESS, cycles};
}

std::tuple<ErrorCode, double, double>
measureThroughputInSubprocess(unsigned Opcode, initType RegInitValue, long Immediate) {
    // allocate memory to communicate result
    double *sharedLowerBound = static_cast<double *>(
        mmap(NULL, sizeof(double), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    double *sharedUpperBound = static_cast<double *>(
        mmap(NULL, sizeof(double), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    ErrorCode *sharedEC = static_cast<ErrorCode *>(
        mmap(NULL, sizeof(ErrorCode), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    char *sharedMessage = static_cast<char *>(
        mmap(NULL, 300, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));

    if (sharedUpperBound == MAP_FAILED || sharedLowerBound == MAP_FAILED ||
        sharedEC == MAP_FAILED || sharedMessage == MAP_FAILED) {
        perror("mmap");
        return {E_MMAP, -1, -1};
    }

    pid_t pid = fork();
    if (pid == -1) return {E_FORK, -1, -1};

    if (pid == 0) { // Child process
        // move to different process group so parent can kill the whole group if neccessary
        setpgid(0, 0);

        ErrorCode ec;
        double lower;
        double upper;
        std::tie(ec, lower, upper) = measureThroughputInProcess(Opcode, RegInitValue, Immediate);

        *sharedLowerBound = lower;
        *sharedUpperBound = upper;
        *sharedEC = ec;
        std::strncpy(sharedMessage, throughputOutputMessage[Opcode].data(), 299);
        sharedMessage[299] = '\0';
        exit(EXIT_SUCCESS);
    } else { // Parent process
        // move child to different process group so parent can kill the whole group if neccessary
        setpgid(pid, pid);
        // kill child after a timeout to avoid program getting stuck
        // factor 3 because of one normal benchmak, one unrolled benchmark
        // factor 2 as safety to account for runtime apart from benchmarks
        double timeout =
            (maxCyclesPerInstruction * targetLoopBodySize * loopIterations * nRuns * 3 * 2) /
            (clockFrequency * 1e9); // seconds
        ErrorCode ec = killAfterTimeout(pid, timeout);
        int status;
        waitpid(pid, &status, 0);

        // extract child's results
        ErrorCode childEC = *sharedEC;
        double lower = *sharedLowerBound;
        double upper = *sharedUpperBound;
        std::string message = std::string(sharedMessage);
        munmap(sharedEC, sizeof(ErrorCode));
        munmap(sharedLowerBound, sizeof(double));
        munmap(sharedUpperBound, sizeof(double));
        munmap(sharedMessage, 300);

        if (ec != SUCCESS) return {ec, -1, -1};
        if (WIFSIGNALED(status)) {
            if (WTERMSIG(status) == SIGSEGV) return {E_SIGSEGV, -1, -1};
            if (WTERMSIG(status) == SIGILL) return {E_ILLEGAL_INSTRUCTION, -1, -1};
            return {E_SIGNAL, -1, -1};
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) != EXIT_SUCCESS)
            return {E_UNREACHABLE, -1, -1};

        // everything went well regarding the execution
        throughputOutputMessage[Opcode] = message;
        return {childEC, lower, upper};
    }
}

std::pair<ErrorCode, double>
measureLatencyInSubprocess(const std::vector<LatMeasurement> &Measurements, unsigned LoopIterations,
                           initType RegInitValue, long Immediate) {
    // allocate memory to communicate result
    double *sharedResult = static_cast<double *>(
        mmap(NULL, sizeof(double), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    ErrorCode *sharedEC = static_cast<ErrorCode *>(
        mmap(NULL, sizeof(ErrorCode), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));

    if (sharedResult == MAP_FAILED || sharedEC == MAP_FAILED) {
        perror("mmap");
        return {E_MMAP, -1};
    }

    pid_t pid = fork();
    if (pid == -1) return {E_FORK, -1};

    if (pid == 0) { // Child process
        // move to different process group so parent can kill the whole group if neccessary
        setpgid(0, 0);

        ErrorCode ec;
        double res;
        std::tie(ec, res) =
            measureLatencyInProcess(Measurements, LoopIterations, RegInitValue, Immediate);

        *sharedResult = res;
        *sharedEC = ec;
        exit(EXIT_SUCCESS);
    } else { // Parent process
        // move child to different process group so parent can kill the whole group if neccessary
        setpgid(pid, pid);
        // kill child after a timeout to avoid program getting stuck
        // factor 3 because of one normal benchmak, one unrolled benchmark
        // factor 2 as safety to account for runtime apart from benchmarks
        double timeout =
            (maxCyclesPerInstruction * targetLoopBodySize * loopIterations * nRuns * 3 * 2) /
            (clockFrequency * 1e9); // seconds
        ErrorCode ec = killAfterTimeout(pid, timeout);
        int status;
        waitpid(pid, &status, 0);

        // extract child's results
        ErrorCode childEC = *sharedEC;
        double res = *sharedResult;
        munmap(sharedResult, sizeof(double));
        munmap(sharedEC, sizeof(ErrorCode));

        if (ec != SUCCESS) return {ec, {}};
        if (WIFSIGNALED(status)) {
            if (WTERMSIG(status) == SIGSEGV) return {E_SIGSEGV, {}};
            if (WTERMSIG(status) == SIGILL) return {E_ILLEGAL_INSTRUCTION, {}};
            return {E_SIGNAL, {}};
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) != EXIT_SUCCESS) return {E_UNREACHABLE, {}};

        return {childEC, res};
    }
}

std::pair<ErrorCode, std::vector<double>>
measureManualInSubprocess(std::string SPath, unsigned Runs, unsigned NumInst,
                          unsigned LoopIterations, std::string FunctionName, std::string InitName) {
    // allocate memory to communicate result
    double *sharedResults = static_cast<double *>(mmap(
        NULL, Runs * sizeof(double), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    ErrorCode *sharedEC = static_cast<ErrorCode *>(
        mmap(NULL, sizeof(ErrorCode), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));

    if (sharedResults == MAP_FAILED || sharedEC == MAP_FAILED) {
        perror("mmap");
        return {E_MMAP, {}};
    }

    pid_t pid = fork();
    if (pid == -1) return {E_FORK, {}};

    if (pid == 0) { // Child process
        auto [EC, res] =
            measureManualInProcess(SPath, Runs, NumInst, LoopIterations, FunctionName, InitName);
        *sharedEC = EC;
        for (unsigned i = 0; i < res.size() && i < Runs; i++)
            sharedResults[i] = res[i];

        exit(EXIT_SUCCESS);
    } else { // Parent process
        // manual mode has no timeout, this is only one run, user can cancel it manually
        int status;
        waitpid(pid, &status, 0);

        // extract child's results
        ErrorCode childEC = *sharedEC;
        std::vector<double> res;
        for (unsigned i = 0; i < Runs; i++)
            res.push_back(sharedResults[i]);
        munmap(sharedResults, Runs * sizeof(double));
        munmap(sharedEC, sizeof(ErrorCode));

        if (WIFSIGNALED(status)) {
            if (WTERMSIG(status) == SIGSEGV) return {E_SIGSEGV, {}};
            if (WTERMSIG(status) == SIGILL) return {E_ILLEGAL_INSTRUCTION, {}};
            return {E_SIGNAL, {}};
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) != EXIT_SUCCESS) return {E_UNREACHABLE, {}};

        return {childEC, res};
    }
}

// run small test to check if execution results in ILLEGAL_INSTRUCTION or fails in any other way
ErrorCode canMeasure(LatMeasurement Measurement, initType RegInit, long Immediate) {
    auto [EC, lat] = measureLatency({Measurement}, 2, RegInit, Immediate);
    if (finishedExecution(EC)) return SUCCESS;
    return EC;
}

void buildTPDatabase(std::vector<unsigned> Opcodes, initType RegInitValue, long Immediate) {
    dbg(__func__, "Opcodes.size(): ", Opcodes.size());
    // mark instructions to be measured
    for (unsigned opcode : Opcodes)
        throughputDatabase[opcode].ec = NO_ERROR_CODE;

    bool gotNewMeasurement = true;
    while (gotNewMeasurement) {
        gotNewMeasurement = false;
        size_t progress = 0;
        for (unsigned opcode : Opcodes) {
            displayProgress({{"Measurement", progress++, Opcodes.size()}},
                            str(getEnv().MCII->getName(opcode), "(", opcode, ")"));
            // check if this was already measured
            if (throughputDatabase.find(opcode) != throughputDatabase.end())
                if (throughputDatabase[opcode].ec != E_NO_HELPER &&
                    throughputDatabase[opcode].ec != NO_ERROR_CODE)
                    continue;
            // check if this opcode can be measured
            ErrorCode ec = isValid(opcode);
            if (ec != SUCCESS) {
                dbg(__func__, "Opcode ", opcode, " is not valid: ", ecToString(ec));
                throughputDatabase[opcode] = {opcode, ec, -1, -1};
                throughputOutputMessage[opcode] += str("\t", throughputDatabase[opcode], "\n");
                continue;
            }
            auto [EC, lowerTP, upperTP] = measureThroughput(opcode, RegInitValue, Immediate);
            throughputDatabase[opcode] = {opcode, EC, lowerTP, upperTP};
            throughputOutputMessage[opcode] += str("\t", throughputDatabase[opcode], "\n");

            if (EC == SUCCESS) gotNewMeasurement = true;
        }
        std::cerr << std::endl;
    }
    for (auto entry : throughputOutputMessage) {
        out(*ios, "-----", getEnv().MCII->getName(entry.first), "-----");
        out(*ios, entry.second);
    }
}

void buildLatDatabase(initType RegInitValue, long Immediate) {
    out(*ios, "Number of measurements: ", latencyDatabase.size());
    // opcodes which cannot be measured as (e.g. because they are not supported on the platform)
    std::set<unsigned> opcodeBlacklist;
    std::set<DependencyType> completedTypes;

    // classify measurements by operand combination, measure if trivial
    if (showProgress) std::cout << "\nphase1: trivial measurements" << std::endl;
    size_t progressPhaseOne = 0;
    std::map<DependencyType, std::vector<LatMeasurement *>> classifiedMeasurements;
    for (auto &measurement : latencyDatabase) {
        displayProgress({{"Measurement", ++progressPhaseOne, latencyDatabase.size()}},
                        str("Opcode: ", measurement.opcode));
        if (measurement.type.isSymmetric()) {
            // symmetric means the operand read and written to are of the same type.
            // e.g. GR16 -> GR16. Those can build a latency chain on their own
            auto [EC, lat] = measureLatency({measurement}, loopIterations, RegInitValue, Immediate);
            measurement.ec = EC;
            measurement.lowerBound = lat;
            measurement.upperBound = lat;
            classifiedMeasurements[measurement.type].emplace_back(&measurement);
            completedTypes.insert(measurement.type); // blacklist symmetric for phase 2
            if (EC == SUCCESS) {
                latencyOutputMessage[measurement.opcode] +=
                    str("\t", measurement.toStringWithBounds(), "\n\t\t Successful, latency: ", lat,
                        "\n");
            } else if (EC == W_MULTIPLE_DEPENDENCIES)
                latencyOutputMessage[measurement.opcode] +=
                    str("\t", measurement.toStringWithBounds(),
                        "\n\t\tWARNING generated instructions have multiple dependencies. "
                        "If they have different latencies the lower one will be shadowed\n");
            else if (invalidatesOpcode(EC)) {
                latencyOutputMessage[measurement.opcode] +=
                    str("\t", measurement.toStringWithBounds(), "\n\t\t", ecToString(EC),
                        ", this instruction cannot be measured on this platform\n");
                opcodeBlacklist.emplace(measurement.opcode);
            }
        } else {
            // This is not symmetric, it can only be measured in pair with another instruction
            // which has the same dependencyType but reversed. e.g. GR16 -> EFLAGS and EFLAGS ->
            // GR16.
            classifiedMeasurements[measurement.type].emplace_back(&measurement);
        }
    }

    // now iterate over all pairs A, B of dependencyTypes where A.reversed() == B and do the
    // measurements of those types
    // e.g. if A is GR16 -> EFLAGS, B is EFLAGS -> GR16 and we can measure combinations of
    // instructions in A and B
    if (showProgress) std::cout << "\nphase2: measurements with helpers" << std::endl;
    out(*ios, "\n\nReport on finding helpers for dependency types:");
    unsigned progressPhaseTwo = 0;
    for (auto &[dTypeA, measurementsA] : classifiedMeasurements) {
        displayProgress(
            {{str("Latency Type: ", dTypeA), ++progressPhaseTwo, classifiedMeasurements.size()}},
            "determining helpers");
        if (completedTypes.find(dTypeA) != completedTypes.end()) continue;

        DependencyType dTypeB = dTypeA.reversed();
        completedTypes.insert(dTypeA);
        completedTypes.insert(dTypeB);
        out(*ios, "-----", dTypeA, " and ", dTypeB, "-----");
        out(*ios, "\t", measurementsA.size(), " measurements of first Type");
        // Check if there are measurements for dTypeB
        if (classifiedMeasurements.find(dTypeB) == classifiedMeasurements.end()) {
            out(*ios, "\tno measurements of type ", dTypeB, " so ", dTypeA,
                " can also not be measured");
            for (auto &mA : measurementsA)
                mA->ec = E_NO_HELPER;
            continue;
        }
        auto &measurementsB = classifiedMeasurements[dTypeB];
        out(*ios, "\t", measurementsB.size(), " measurements of reversed Type");
        // From now on, if the errorCode doesn't get set by measuring the instructions, it is
        // because there is no helper. Set all error codes to ERROR_NO_HELPER here to avoid
        // duplicate code
        for (auto &mA : measurementsA)
            mA->ec = E_NO_HELPER;
        for (auto &mB : measurementsB)
            mB->ec = E_NO_HELPER;

        // Find the pair of instructions of the current types that has the smallest combined
        // latency. Then use those two instructions to measure all other. This way the resulting
        // ranges are as small as posible
        std::vector<LatMeasurement *>::iterator itA = measurementsA.begin();
        std::vector<LatMeasurement *>::iterator itB = measurementsB.begin();
        LatMeasurement *smallestA = nullptr;
        LatMeasurement *smallestB = nullptr;
        double minCombinedLat = 1000;
        // first make sure we have a starting point for each type
        while (itA != measurementsA.end()) {
            LatMeasurement *mA = *(itA++);
            if (opcodeBlacklist.find(mA->opcode) != opcodeBlacklist.end()) continue;
            const ErrorCode EC = canMeasure(*mA, RegInitValue, Immediate);
            if (EC != SUCCESS) {
                out(*ios, "\tcannot measure ", mA->toString(), " ", ecToString(EC));
                opcodeBlacklist.emplace(mA->opcode);
                continue;
            }
            while (itB != measurementsB.end()) {
                LatMeasurement *mB = *(itB++);
                if (mB->opcode == mA->opcode) continue;
                if (opcodeBlacklist.find(mB->opcode) != opcodeBlacklist.end()) continue;
                const ErrorCode EC = canMeasure(*mB, RegInitValue, Immediate);
                if (EC != SUCCESS) {
                    out(*ios, "\tcannot measure ", mB->toString(), " ", ecToString(EC));
                    opcodeBlacklist.emplace(mB->opcode);
                    continue;
                }
                auto [EC1, lat] =
                    measureLatency({*mA, *mB}, loopIterations, RegInitValue, Immediate);
                if (isError(EC1)) {
                    out(*ios,
                        "\tVery unusual: both instructions can be executed "
                        "individually but fail when interleaved: \n\t\t",
                        *mA, "\t", *mB);

                    continue;
                }
                smallestA = mA;
                smallestB = mB;
                break;
            }
            if (smallestB != nullptr) break;
        }
        if (smallestA == nullptr) {
            out(*ios, "\tdid not find a pair that can be measured");
            continue;
        }
        // measure the combined latency of the two instructions as a baseline
        auto [EC, lat] =
            measureLatency({*smallestA, *smallestB}, loopIterations, RegInitValue, Immediate);
        if (isError(EC)) {
            out(*ios,
                "\tcannot measure type. very unusual: both instructions can be executed "
                "individually but fail when interleaved: \n\t",
                *smallestA, "\n\t", *smallestB);
            // TODO we could still try to find another baseline pair
            continue;
        }
        minCombinedLat = lat;
        // now go through both types and find the combination with minimal latency.
        // alternate between incrementing the iterators if the latency improved
        std::string currentIterator = "A";
        while (itA != measurementsA.end() || itB != measurementsB.end()) {
            LatMeasurement *mA;
            LatMeasurement *mB;
            // store measurement to work with in mA/mB, the current smallest candidate in the other
            // one and increment current iterator
            if (currentIterator == "A") {
                if (itA == measurementsA.end()) {
                    currentIterator = "B";
                    continue;
                }
                mA = *(itA++);
                mB = smallestB;
            } else {
                if (itB == measurementsB.end()) {
                    currentIterator = "A";
                    continue;
                }
                mA = smallestA;
                mB = *(itB++);
            }
            if (opcodeBlacklist.find(mA->opcode) != opcodeBlacklist.end() ||
                opcodeBlacklist.find(mB->opcode) != opcodeBlacklist.end() ||
                mA->opcode == mB->opcode)
                continue;

            auto [EC, lat] = measureLatency({*mA, *mB}, loopIterations, RegInitValue, Immediate);
            if (isError(EC)) {
                out(*ios, "\tMeasuring ", *mA, " and ", *mB,
                    " was unsuccessful, EC: ", ecToString(EC));
                if (currentIterator == "A") {
                    out(*ios, "\t assuming ", *mA, " was the problem and skipping it");
                    mA->ec = EC;
                } else {
                    out(*ios, "\t assuming ", *mB, " was the problem and skipping it");
                    mB->ec = EC;
                }
                continue;
            }
            if (EC == W_MULTIPLE_DEPENDENCIES) {
                // TODO this check technically should invalidate the combination of instructions not
                // current one
                out(*ios, "\tDetected multiple dependencies between ", *mA, " and ", *mB,
                    "so they are not useful as helper combination");
                continue;
            }

            if (lat < minCombinedLat) {
                if (isUnusualLat(lat) && !isUnusualLat(minCombinedLat)) {
                    out(*ios, "\tUnusual ", lat, " from ", *mA, " and ", *mB,
                        "latency would be lower but current candidate pair has clean latency, "
                        "discarding this result");
                    continue;
                }
                if (lat < 2 && !equalWithTolerance(lat, 2)) {
                    out(*ios, "\tUnusual ", lat, " from ", *mA, " and ", *mB,
                        "lower than 2, discarding this result");
                    continue;
                }
                if (currentIterator == "A") {
                    smallestA = mA;
                    currentIterator = "B";
                } else {
                    smallestB = mB;
                    currentIterator = "A";
                }
                minCombinedLat = lat;
                out(*ios, "\tNew pair: ", *mA, " ", *mB, "with latency ", lat);
                // Optimization: there is nothing better than two instructions with latency 1 cy
                if (equalWithTolerance(minCombinedLat, 2)) break;
            }
        }

        smallestA->lowerBound = 1;
        smallestA->upperBound = minCombinedLat - 1;
        smallestB->lowerBound = 1;
        smallestB->upperBound = minCombinedLat - 1;
        out(*ios, "\tFound helper instructions ", *smallestA, " and ", *smallestB,
            " with combined latency ", minCombinedLat);
        // smallestA and smallestB now are the measurements with the lowest combined latency
        // Use them to measure everything else
        unsigned totalMeasurements = measurementsA.size() + measurementsB.size();
        unsigned progressMeasurements = 0;
        for (LatMeasurement *mA : measurementsA) {
            displayProgress(
                {{str("Latency Type: ", dTypeA), progressPhaseTwo, classifiedMeasurements.size()},
                 {"Measurement", ++progressMeasurements, totalMeasurements}},
                "");
            if (opcodeBlacklist.find(mA->opcode) != opcodeBlacklist.end()) continue;
            auto [EC, lat] =
                measureLatency({*mA, *smallestB}, loopIterations, RegInitValue, Immediate);
            mA->ec = EC;
            mA->lowerBound = lat - smallestB->upperBound;
            mA->upperBound = lat - smallestB->lowerBound;
            latencyOutputMessage[mA->opcode] += str("\t", mA->toStringWithBounds(), "\n");
            if (!isError(EC)) {
                latencyOutputMessage[mA->opcode] +=
                    str("\t\tDependencies:\n\t\t\t", *smallestA, "\n\t\t\t", *smallestB, "\n");
                latencyOutputMessage[mA->opcode] += str("\t\tCombined result: ", lat, " cycles\n");
            }
        }
        for (LatMeasurement *mB : measurementsB) {
            displayProgress(
                {{str("Latency Type: ", dTypeA), progressPhaseTwo, classifiedMeasurements.size()},
                 {"Measurement", ++progressMeasurements, totalMeasurements}},
                "");
            if (opcodeBlacklist.find(mB->opcode) != opcodeBlacklist.end()) continue;
            // mB has to come first as the first instruction in the benchmark determines the name of
            // the debug .s file
            auto [EC, lat] =
                measureLatency({*mB, *smallestA}, loopIterations, RegInitValue, Immediate);
            mB->ec = EC;
            mB->lowerBound = lat - smallestA->upperBound;
            mB->upperBound = lat - smallestA->lowerBound;
            if (isUnusualLat(mB->lowerBound)) mB->ec = E_UNUSUAL_LATENCY;

            latencyOutputMessage[mB->opcode] += str("\t", mB->toStringWithBounds(), "\n");
            if (!isError(EC)) {
                latencyOutputMessage[mB->opcode] +=
                    str("\t\tDependencies:\n\t\t\t", *smallestA, "\n\t\t\t", *smallestB, "\n");
                latencyOutputMessage[mB->opcode] += str("\t\tCombined result: ", lat, " cycles\n");
            }
        }
    }

    // Print report strings collected
    out(*ios, "\n\nReport on individual measurements:");
    for (auto entry : latencyOutputMessage) {
        out(*ios, "-----", getEnv().MCII->getName(entry.first), "-----");
        out(*ios, entry.second);
    }
}

void printInstructionInfo(unsigned Opcode, bool Internal) {
    const MCInstrDesc &desc = getEnv().MCII->get(Opcode);
    if (desc.isPseudo()) {
        out(std::cout, getEnv().MCII->getName(Opcode), ": pseudo instruction {opcode: ", Opcode,
            "}");
        return;
    }
    if (Internal) {
        std::string res;
        std::map<unsigned, std::string> opTypeMap = {
            {MCOI::OPERAND_UNKNOWN, "OPERAND_UNKNOWN"},
            {MCOI::OPERAND_IMMEDIATE, "OPERAND_IMMEDIATE"},
            {MCOI::OPERAND_REGISTER, "OPERAND_REGISTER"},
            {MCOI::OPERAND_MEMORY, "OPERAND_MEMORY"},
            {MCOI::OPERAND_PCREL, "OPERAND_PCREL"},
            {MCOI::OPERAND_FIRST_GENERIC, "OPERAND_FIRST_GENERIC"},
            {MCOI::OPERAND_GENERIC_0, "OPERAND_GENERIC_0"},
            {MCOI::OPERAND_GENERIC_1, "OPERAND_GENERIC_1"},
            {MCOI::OPERAND_GENERIC_2, "OPERAND_GENERIC_2"},
            {MCOI::OPERAND_GENERIC_3, "OPERAND_GENERIC_3"},
            {MCOI::OPERAND_GENERIC_4, "OPERAND_GENERIC_4"},
            {MCOI::OPERAND_GENERIC_5, "OPERAND_GENERIC_5"},
            {MCOI::OPERAND_LAST_GENERIC, "OPERAND_LAST_GENERIC"},
            {MCOI::OPERAND_FIRST_GENERIC_IMM, "OPERAND_FIRST_GENERIC_IMM"},
            {MCOI::OPERAND_GENERIC_IMM_0, "OPERAND_GENERIC_IMM_0"},
            {MCOI::OPERAND_LAST_GENERIC_IMM, "OPERAND_LAST_GENERIC_IMM"},
            {MCOI::OPERAND_FIRST_TARGET, "OPERAND_FIRST_TARGET"},
        };
        res = str(getEnv().MCII->getName(Opcode), " [ ");
        for (auto opInfo : desc.operands()) {
            if (opTypeMap.find(opInfo.OperandType) == opTypeMap.end())
                res = str(res, int(opInfo.OperandType), " ");
            else
                res = str(res, opTypeMap[opInfo.OperandType], " ");
        }
        out(std::cout, res, "] {opcode: ", Opcode, ", mayLoad:", desc.mayLoad(),
            ", mayStore:", desc.mayStore(), "}");
    } else {
        const InstructionForm &instructionForm = instructionForms.get(Opcode);
        out(std::cout, instructionForm, " {opcode: ", Opcode, ", mayLoad:", desc.mayLoad(),
            ", mayStore:", desc.mayStore(), "}");
    }
}

bool testAssemblyLocation(std::string SPath, std::string SOPath) {
    pid_t pid = fork();
    if (pid == -1) return false;

    if (pid == 0) { // Child process
        benchmarkRunner = std::make_unique<BenchmarkRunner>(SPath, SOPath, clockFrequency,
                                                            maxCyclesPerInstruction, false);
        AssemblyFile assembly;
        assembly.addBenchFunction("test", "", "", "", "", 1);
        ErrorCode ec = benchmarkRunner->assembleBenchmark(assembly);
        if (isError(ec)) {
            out(std::cout, "Cannot assemble benchmarks with paths ", SPath, " ", SOPath,
                " trying to use a different location.");
            exit(EXIT_FAILURE);
        }
        std::tie(ec, std::ignore) = benchmarkRunner->runBenchmark(assembly, 1, 1);
        if (isError(ec)) {
            out(std::cout, "Cannot run benchmarks at path ", SOPath,
                " trying to use a different location.");
            exit(EXIT_FAILURE);
        }

        exit(EXIT_SUCCESS);
    } else { // Parent process
        int status;
        waitpid(pid, &status, 0);
        if (WIFEXITED(status) && WEXITSTATUS(status) != EXIT_SUCCESS) return false;

        return true;
    }
}

int run(int Argc, char **Argv) {
    std::string cpu = "";
    std::string march = "";
    CLI::App app{"winic"};
    app.add_flag("-d,--debug", debug, "Enable debug output")->default_val(false);
    // not tested, used in case llvm cant detect platform
    app.add_option("-c,--cpu", cpu, "CPU model");
    app.add_option("-m,--march", march, "Architecture");
    app.set_version_flag("-v,--version", WINIC_VERSION, "Show version");

    std::vector<std::string> instrNames;
    unsigned minOpcode = 0;
    unsigned maxOpcode = 0;
    bool noReport = false;
    std::string databasePath = "";
    std::string regInitValueString = "7.0";
    std::string immValueString = "";
    std::string memory;
    std::string x87fp;
    includeMemory = true;
    includeNonMemory = true;
    useLoopOverheadCorrection = true;
    maxCyclesPerInstruction = 300;
    loopIterations = 1e6;
    targetLoopBodySize = 12;
    unrollFactor = 1;
    auto *tp = app.add_subcommand("TP", "Throughput");
    auto *tpInstOpt =
        tp->add_option("-i,--instruction", instrNames, "LLVM Instruction names or opcodes");
    tp->add_option("-f,--frequency", clockFrequency, "Frequency in GHz")->required();
    tp->add_option("-o,--output", databasePath,
                   "Path to the .yaml file to save the results to. If the file already exists new "
                   "values will be overwritten. If no file is specified, a timestamped one will "
                   "be generated. If set to /dev/null no file will be generated");
    tp->add_option("--register-init-value", regInitValueString,
                   "Value to set registers to before benchmark. Accepts decimal, octal with "
                   "prefix 0, hexadecimal with prefix 0x, or floating point e.g. 7.0")
        ->default_val("7.0");
    tp->add_option("--immediate-value", immValueString,
                   "Value to use for immediates. Accepts decimal, octal with "
                   "prefix 0 or hexadecimal with prefix 0x")
        ->default_val("7");
    tp->add_option("--runs", nRuns,
                   "Repeat each measurement multiple times and take the minimum runtime.")
        ->default_val(4);
    tp->add_option(
          "--loop-overhead-correction", useLoopOverheadCorrection,
          "Do additional 2x unrolled benchmarks to correct for the loop overhead. Increases "
          "the runtime by a factor of 3")
        ->default_val(true);
    tp->add_option("--loop-iterations", loopIterations,
                   "Number of loop iterations of the kernel. Higher values increase precision but "
                   "also increase runtime.")
        ->default_val(1000000);
    tp->add_option("--loop-size", targetLoopBodySize,
                   "Target Number of instructions in the Loop body. Shorter bodies might be "
                   "generated if there are not enough registers.")
        ->default_val(12);
    tp->add_option("--unroll-factor", unrollFactor, "Unroll the generated loop body N times.")
        ->default_val(1);
    tp->add_flag("--no-report", noReport, "Don't generate report file")->default_val(false);
    tp->add_flag("--output-asm", outputASM, "Write generated benchmarks to asm/")
        ->default_val(false);
    tp->add_option("--memory", memory, "Include instructions accessing memory")
        ->default_val("all")
        ->check(CLI::IsMember({"all", "only", "none"}));
    tp->add_option("--x87-fp", x87fp, "Include x87 floating point instructions")
        ->default_val("none")
        ->check(CLI::IsMember({"all", "only", "none"}));
    tp->add_option("--runtime-limit", maxCyclesPerInstruction,
                   "Set a limit for the time spent on an instruction in cycles. If a run takes "
                   "longer than the limit it gets aborted")
        ->default_val("300");
    tp->add_option("--run-in-subprocess", runInSubprocess,
                   "Execute each benchmark in a subprocess. It is recommended to only turn this "
                   "off for debugging purposes")
        ->default_val(true);
    tp->add_flag("--keep-empty-entries", keepEmptyEntries,
                 "Include instructions in the output even if they do not have any values.")
        ->default_val(false);
    tp->add_option("--min-opcode", minOpcode, "Minimum opcode to measure")->excludes(tpInstOpt);
    tp->add_option("--max-opcode", maxOpcode, "Maximum opcode to measure")->excludes(tpInstOpt);

    auto *lat = app.add_subcommand("LAT", "Latency");
    auto *latInstOpt =
        lat->add_option("-i,--instruction", instrNames, "LLVM Instruction names or opcodes");
    lat->add_option("-f,--frequency", clockFrequency, "Frequency in GHz")->required();
    lat->add_option("-o,--output", databasePath,
                    "Path to the .yaml file to save the results to. If the file already exists new "
                    "values will be overwritten. If no file is specified, a timestamped one will "
                    "be generated. If set to /dev/null no file will be generated");
    lat->add_option("--register-init-value", regInitValueString,
                    "Value to set registers to before benchmark. Accepts decimal, octal with "
                    "prefix 0, hexadecimal with prefix 0x, or floating point e.g. 7.0")
        ->default_val("7.0");
    lat->add_option("--immediate-value", immValueString,
                    "Value to use for immediates. Accepts decimal, octal with "
                    "prefix 0 or hexadecimal with prefix 0x")
        ->default_val("7");
    lat->add_option("--runs", nRuns,
                    "Repeat each measurement multiple times and take the minimum runtime.")
        ->default_val(4);
    lat->add_option(
           "--loop-overhead-correction", useLoopOverheadCorrection,
           "Do additional 2x unrolled benchmarks to correct for the loop overhead. Increases "
           "the runtime by a factor of 3")
        ->default_val(true);
    lat->add_option("--loop-iterations", loopIterations,
                    "Number of loop iterations of the kernel. Higher values increase precision but "
                    "also increase runtime.")
        ->default_val(1000000);
    lat->add_option("--loop-size", targetLoopBodySize,
                    "Target Number of instructions in the Loop body. Shorter bodies might be "
                    "generated if there are not enough registers.")
        ->default_val(12);
    lat->add_option("--unroll-factor", unrollFactor, "Unroll the generated loop body N times.")
        ->default_val(1);
    lat->add_flag("--no-report", noReport, "Don't generate report file")->default_val(false);
    lat->add_flag("--output-asm", outputASM, "Write generated benchmarks to asm/")
        ->default_val(false);
    lat->add_option("--memory", memory, "Include instructions accessing memory")
        ->default_val("all")
        ->check(CLI::IsMember({"all", "only", "none"}));
    lat->add_option("--x87-fp", x87fp, "Include x87 floating point instructions")
        ->default_val("none")
        ->check(CLI::IsMember({"all", "only", "none"}));
    lat->add_option("--runtime-limit", maxCyclesPerInstruction,
                    "Set a limit for the time spent on an instruction in cycles. If a run takes "
                    "longer than the limit it gets aborted")
        ->default_val("300");
    lat->add_option("--run-in-subprocess", runInSubprocess,
                    "Execute each benchmark in a subprocess. It is recommended to only turn this "
                    "off for debugging purposes")
        ->default_val(true);
    lat->add_flag("--keep-empty-entries", keepEmptyEntries,
                  "Include instructions in the output even if they do not have any values.")
        ->default_val(false);
    lat->add_option("--min-opcode", minOpcode, "Minimum opcode to measure")->excludes(latInstOpt);
    lat->add_option("--max-opcode", maxOpcode, "Maximum opcode to measure")->excludes(latInstOpt);

    bool internal = false;
    auto *info = app.add_subcommand("INFO", "Latency");
    info->add_option("-i,--instruction", instrNames, "LLVM Instruction names");
    info->add_flag("--internal", internal, "Print LLVM internal info without WINIC abstraction");

    auto *enc = app.add_subcommand("ENC", "re-encode database");
    enc->add_option("FILE", databasePath, "Path to WINIC database");

    std::string sPath, funcName, initName = "";
    unsigned numInst;
    auto *man = app.add_subcommand("MAN", "Manual");
    man->add_option("-f,--frequency", clockFrequency, "Frequency in GHz")->required();
    man->add_option("-p,--path", sPath, "Assembly file path")->required()->check(CLI::ExistingPath);
    man->add_option("--func-name", funcName, "Function to benchmark")->required();
    man->add_option("-n,--num-instructions", numInst, "Number of instructions in loop")->required();
    man->add_option("--init-name", initName, "Initialization function");
    man->add_option("--runs", nRuns,
                    "Repeat each measurement multiple times and take the minimum runtime.")
        ->default_val(4);
    man->add_option("--loop-iterations", loopIterations,
                    "Number of loop iterations of the kernel. Higher values increase precision but "
                    "also increase runtime.")
        ->default_val(1000000);
    man->add_option("--run-in-subprocess", runInSubprocess,
                    "Execute each benchmark in a subprocess. It is recommended to only turn this "
                    "off for debugging purposes")
        ->default_val(true);

    app.require_subcommand(1, 1);
    CLI11_PARSE(app, Argc, Argv)

    // check if WINIC_CLANG_PATH is set
    std::string clangPath = WINIC_CLANG_PATH;
    if (clangPath == "usr/bin/clang") {
        out(std::cerr, "WINIC_CLANG_PATH not set, trying default usr/bin/clang");
    }

    // process regInitValue and immValue

    initType regInitValue;
    if (contains(regInitValueString, '.')) {
        regInitValue = std::stod(regInitValueString);
    } else {
        regInitValue = static_cast<uint64_t>(std::stoll(regInitValueString, nullptr, 0));
    }
    long immValue = std::stoll(immValueString, nullptr, 0);

    // configure output
    std::cout.precision(3);
    ios->precision(3);
    std::string timestamp = generateTimestamp();

    if (noReport || *man || *info || *enc)
        setOutputToFile("/dev/null");
    else if (*tp)
        setOutputToFile("report_TP_" + timestamp);
    else if (*lat)
        setOutputToFile("report_LAT_" + timestamp);

    if (*enc) {
        if (!std::filesystem::exists(databasePath)) {
            out(std::cerr, "ERROR: database path does not exist");
            return 1;
        }
        if (loadYaml(databasePath) != SUCCESS) {
            out(std::cerr, "ERROR: re-encode failed. The database is corrupted or not compatible "
                           "with the current WINIC "
                           "version.");
            return 1;
        }
        // ENC mode does not need to run natively, try to set up for the architecture specified in
        // the database
        ErrorCode ec = getEnv().setUp(getIOArchitecture(), getIOCpu());
        if (ec != SUCCESS) {
            std::cerr << "failed to set up environment for non-native arch: " << ecToString(ec)
                      << std::endl;
            return 1;
        }
        if (reEncodeDatabase() != SUCCESS) {
            out(std::cerr, "ERROR: re-encoding failed.");
            return 1;
        }
        if (saveYaml(databasePath) != SUCCESS) {
            out(std::cerr, "ERROR: saving the database failed.");
            return 1;
        }
        out(std::cout, "Re-encoding successful");
        return 0;
    }

    // environment setup
    ErrorCode ec = getEnv().setUp(march, cpu);
    if (ec != SUCCESS) {
        std::cerr << "failed to set up environment: " << ecToString(ec) << std::endl;
        return 1;
    }

    // log configuration
    std::ostringstream command;
    for (int i = 0; i < Argc; ++i)
        command << Argv[i] << " ";
    out(*ios, "WINIC version ", WINIC_VERSION);
    out(*ios, "Timestamp: ", timestamp);
    out(*ios, "Command: ", command.str());
    out(*ios, "Frequency: ", clockFrequency, " GHz");
    out(*ios, "Runs per kernel: ", nRuns);
    out(*ios, "Arch: ", getEnv().MSTI->getCPU().str());

    struct timeval start, end;
    gettimeofday(&start, NULL);
    if (*man) outputASM = true;
    if (*tp || *lat || *man) {
        // Determine where benchmarks will be assembled and executed. Default is /dev/shm but some
        // systems may have it mounted with noexec.
        std::vector<std::string> pathOptions = {"/dev/shm"};
        if (const char *tmp = std::getenv("TMPDIR")) pathOptions.emplace_back(std::string(tmp));
        pathOptions.emplace_back("/tmp");
        pathOptions.emplace_back(".");

        // Try to do as much as possible on /dev/shm
        std::string sPath = "";
        std::string soPath = "";
        for (auto sPathOption : pathOptions) {
            for (auto soPathOption : pathOptions) {
                if (testAssemblyLocation(sPathOption + "/winic.s", soPathOption + "/winic.so")) {
                    sPath = sPathOption;
                    soPath = soPathOption;
                    break;
                }
            }
            if (!sPath.empty()) break;
        }
        if (sPath.empty()) {
            out(std::cout, "Did not find a location to assemble and run benchmarks, exiting.");
            exit(1);
        } else {
            if (sPath != "/dev/shm" || soPath != "/dev/shm")
                out(std::cout, "Using ", sPath, "/winic.s to assemble and ", soPath,
                    "/winic.so to run benchmarks.");
            benchmarkRunner = std::make_unique<BenchmarkRunner>(
                sPath + "/winic.s", soPath + "/winic.so", clockFrequency, maxCyclesPerInstruction,
                outputASM);
        }
    }
    if (*tp || *lat || *info) {
        // set database path if not supplied
        if (*info) databasePath = "/dev/null";
        if (databasePath != "/dev/null") {
            if (databasePath.empty()) databasePath = str("db_", timestamp, ".yaml");
            if (std::filesystem::exists(databasePath)) {
                out(*ios, "Using existing database: ", databasePath);
                // loading the database is delayed as doing it before the measurements has a
                // negative performance impact, probably due to the frequent forking
            } else
                out(*ios, "Will create new database: ", databasePath);
        }

        // process filters
        if (maxOpcode == 0) maxOpcode = getEnv().MCII->getNumOpcodes();
        includeNonMemory = memory == "all" || memory == "none";
        includeMemory = memory == "all" || memory == "only";
        includeNonX87FP = x87fp == "all" || x87fp == "none";
        includeX87FP = x87fp == "all" || x87fp == "only";

        // skip instructions which take long and are irrelevant
        std::set<std::string> skipInstructions;
        std::unordered_set<unsigned> opcodeBlacklist;

        if (getEnv().isX86()) {
            // those each take > 300 cycles on Zen4, together doubling the runtime
            skipInstructions = {"SYSCALL", "CPUID",   "RDSEED16r", "RDSEED32r", "RDSEED64r",
                                "RDTSC",   "SLDT16r", "SLDT32r",   "SLDT64r",   "SMSW16r",
                                "SMSW32r", "SMSW64r", "STR16r",    "STR32r",    "STR64r"};
        }
        for (auto name : skipInstructions)
            opcodeBlacklist.insert(getEnv().getOpcode(name));

        std::vector<unsigned> opcodes;
        // process instruction names or regexes
        for (auto instrName : instrNames) {
            if (instrName.find_first_of(".*+?[]()|") != std::string::npos) {
                // this is a regex, add all matching opcodes
                std::regex rgx(instrName);
                std::vector<std::string> matchedNames;
                for (unsigned opcode = 0; opcode < getEnv().MCII->getNumOpcodes(); opcode++) {
                    std::string name = getEnv().MCII->getName(opcode).data();
                    try {
                        if (std::regex_match(name, rgx)) {
                            opcodes.emplace_back(opcode);
                            matchedNames.emplace_back(name);
                            dbg(__func__, "Adding opcode ", opcode, " with name ", name,
                                " matching regex ", instrName);
                        }
                    } catch (std::regex_error &e) {
                        std::cerr << "Invalid regex \"" << instrName << "\": " << e.what()
                                  << std::endl;
                        exit(1);
                    }
                }
                if (matchedNames.size() == 0) {
                    out(std::cerr, "ERROR: regex ", instrName,
                        " did not resolve to any LLVM instruction name, aborting");
                    exit(EXIT_FAILURE);
                }
                out(*ios, "Instructions added by regex \"", instrName, "\": ", matchedNames.size());
                out(std::cout, "Instructions added by regex \"", instrName,
                    "\": ", matchedNames.size());
            } else if (isUnsignedInt(instrName)) {
                // treat as an opcode directly
                unsigned opcode = std::stoul(instrName);
                if (opcode >= getEnv().MCII->getNumOpcodes()) {
                    std::cerr << "No instruction with opcode \"" << instrName << "\"" << std::endl;
                    exit(1);
                }
                opcodes.emplace_back(opcode);
            } else {
                // normal LLVM instruction name
                unsigned opcode = getEnv().getOpcode(instrName.data());
                if (opcode == std::numeric_limits<unsigned>::max()) {
                    std::cerr << "No instruction with name \"" << instrName << "\"" << std::endl;
                    exit(1);
                }
                opcodes.emplace_back(opcode);
            }
        }

        // add all opcodes if no instructions were specified
        if (opcodes.empty()) {
            out(*ios, "No instructions specified, measuring all instructions from opcode ",
                minOpcode, " to ", maxOpcode);
            for (unsigned opcode = minOpcode; opcode < maxOpcode; opcode++) {
                // skip instructions in blacklist
                if (opcodeBlacklist.find(opcode) != opcodeBlacklist.end()) {
                    throughputDatabase[opcode].ec = S_MANUALLY;
                    continue;
                }
                opcodes.emplace_back(opcode);
            }
        }

        // decide on output verbosity
        showProgress = opcodes.size() >= 10;
        if (outputASM) {
            prepAsmDir();
            if (opcodes.size() > 100) {
                out(std::cerr, "WARNING: You are about to measure more than 100 instructions with "
                               "--output-asm. This will create a lot of files!");
            }
        }

        if (*tp) {
            out(*ios, "Mode: Throughput");
            if (getEnv().isX86()) {
                // measure TEST64rr and MOV64ri32 beforehand, because their tps are needed for
                // interleaving with other instructions
                unsigned opcodeTest = getEnv().getOpcode("TEST64rr");
                auto [EC, lowerTP1, upperTP1] =
                    measureThroughput(opcodeTest, regInitValue, immValue);
                throughputDatabase[opcodeTest] = {opcodeTest, EC, lowerTP1, upperTP1};
                priorityTPHelper.emplace_back(opcodeTest);

                unsigned opcodeMov = getEnv().getOpcode("MOV64ri32");
                auto [EC2, lowerTP2, upperTP2] =
                    measureThroughput(opcodeMov, regInitValue, immValue);
                throughputDatabase[opcodeMov] = {opcodeMov, EC2, lowerTP2, upperTP2};
                priorityTPHelper.emplace_back(opcodeMov);
            }
            buildTPDatabase(opcodes, regInitValue, immValue);
        } else if (*lat) {
            out(*ios, "Mode: Latency");
            if (showProgress) out(std::cout, "building instruction representations");
            int i = 0;
            for (auto opcode : opcodes) {
                displayProgress({{"opcode", i++, opcodes.size()}}, "");
                if (opcodeBlacklist.find(opcode) != opcodeBlacklist.end()) continue;

                auto measurements = genLatMeasurements(opcode);
                latencyDatabase.insert(latencyDatabase.begin(), measurements.begin(),
                                       measurements.end());
            }
            buildLatDatabase(regInitValue, immValue);
        } else if (*info) {
            for (unsigned opcode : opcodes)
                printInstructionInfo(opcode, internal);
        }

        // write results to console
        if (opcodes.size() < 10) {
            for (auto m : latencyDatabase) {
                if (std::find(opcodes.begin(), opcodes.end(), m.opcode) == opcodes.end())
                    continue; // skip prio helpers
                std::cout << m.toStringWithBounds() << std::endl;
            }
            for (auto [opcode, m] : throughputDatabase)
                std::cout << m.toStringWithBounds() << std::endl;
        }

        // save database
        if (databasePath != "/dev/null") {
            // load database if it exists or create new one
            if (std::filesystem::exists(databasePath)) {
                out(*ios, "Loading existing database: ", databasePath);
                const ErrorCode EC = loadYaml(databasePath);
                out(*ios, ecToString(EC));
                if (EC != SUCCESS) {
                    std::string err = str("The database at: ", databasePath,
                                          " is corrupted, creating a new timestamped one");
                    out(*ios, err);
                    std::cerr << err.data() << std::endl;
                    databasePath = str("db_", timestamp, ".yaml");
                }
            } else
                out(*ios, "Creating new database: ", databasePath);

            // update output database with new TP values
            for (auto &[opcode, result] : throughputDatabase) {
                if (result.ec != SUCCESS) continue;
                const ErrorCode EC = updateDatabaseEntryTP(result);
                if (EC != SUCCESS) {
                    std::string msg =
                        str("failed to update database entry for ", result, ": ", ecToString(EC));
                    out(*ios, msg);
                    std::cerr << msg << std::endl;
                }
            }

            // update database with new LAT values
            for (LatMeasurement result : latencyDatabase) {
                const ErrorCode EC = updateDatabaseEntryLAT(result);
                if (EC != SUCCESS) {
                    std::string msg =
                        str("failed to update database entry for ", result, ": ", ecToString(EC));
                    out(*ios, msg);
                    std::cerr << msg << std::endl;
                }
            }
            out(*ios, "Saving database to: ", databasePath);
            const ErrorCode EC = saveYaml(databasePath);
            if (EC != SUCCESS) return 1;
        }
    }

    if (*man) {
        auto [EC, times] = measureManual(sPath, nRuns, numInst, loopIterations, funcName, initName);
        if (EC != SUCCESS) {
            std::cout << "failed for reason: " << ecToString(EC) << std::endl;
            return 1;
        }
        for (auto time : times) {
            std::cout << time << " ";
        }
        double minTime = *std::min_element(times.begin(), times.end());
        std::cout << " min: " << minTime << std::endl;

        // runtime[usec -> sec] * Frequency[GHz -> Hz] / number of instructions executed
        auto [ec, cyclesPerInstruction] =
            calculateCycles(minTime, minTime * 2, numInst, loopIterations, false);
        if (ec != SUCCESS) std::cout << "unreachable" << std::endl;
        std::cout << cyclesPerInstruction << " (clock cycles)" << std::endl;
    }

    gettimeofday(&end, NULL);
    auto totalRuntime = (end.tv_sec - start.tv_sec) + (end.tv_usec - start.tv_usec) / 1e6;
    out(*ios, "total runtime: ", totalRuntime, " (s)");
    std::cout << " done" << std::endl;

    return 0;
}

} // namespace winic

int main(int argc, char **argv) { return winic::run(argc, argv); }
