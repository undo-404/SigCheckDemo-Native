// obf/Passes.cpp -- small LLVM obfuscation plugin.
//
// Passes (run after reg2mem, so the IR has no PHI nodes):
//   mba  -- Mixed Boolean-Arithmetic: add, sub and xor are rewritten as
//           equivalent and/or/xor/shift expressions.
//   bcf  -- Bogus control flow: a block is split and a dead branch on an
//           opaque predicate is added. The predicate is always true, but the
//           optimizer cannot fold it because it reads a mutable global.
//   cff  -- Control-flow flattening with an encrypted state: a state variable
//           and a switch dispatcher drive the original blocks. The state is
//           stored as (block id XOR a per-call key), so the value in memory
//           never matches a case label, and the key changes on every call.
//
// Build:
//   g++ -fPIC -shared -fno-rtti -std=c++17 -I<llvm>/include -D_GNU_SOURCE \
//       Passes.cpp -o libObf.so
// Run:
//   opt -load-pass-plugin=./libObf.so -passes='reg2mem,mba,bcf,cff' in.bc -o out.bc

#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"

#include <random>
#include <vector>

using namespace llvm;

namespace {

std::mt19937& rng() {
    static std::mt19937 gen(0x5c0de123u);
    return gen;
}

unsigned pick(unsigned lo, unsigned hi) {
    if (hi <= lo) return lo;
    return lo + (rng()() % (hi - lo + 1));
}

// Internal mutable globals. The optimizer cannot relate two different
// globals, so a load comparison between them stays opaque.
GlobalVariable* obfGlobal(Module& M, const char* name, uint64_t init) {
    if (GlobalVariable* g = M.getGlobalVariable(name)) return g;
    auto* g = new GlobalVariable(M, Type::getInt64Ty(M.getContext()), false,
                                 GlobalValue::InternalLinkage,
                                 ConstantInt::get(Type::getInt64Ty(M.getContext()),
                                                  init),
                                 name);
    g->setAlignment(Align(8));
    return g;
}

// Holds the same value in both globals, so this is always true. The
// optimizer cannot prove it: the two loads come from different globals.
Value* opaqueTrue(IRBuilder<>& B, Module& M) {
    Value* a = B.CreateLoad(B.getInt64Ty(),
                            obfGlobal(M, "__sc_cfg_a", 0x9e3779b97f4a7c15ULL), true);
    Value* b = B.CreateLoad(B.getInt64Ty(),
                            obfGlobal(M, "__sc_cfg_b", 0x9e3779b97f4a7c15ULL), true);
    return B.CreateICmpEQ(a, b);
}

void junk(IRBuilder<>& B, Module& M) {
    GlobalVariable* g = obfGlobal(M, "__sc_junk", 0x2545f4914f6cdd1dULL);
    Value* v = B.CreateLoad(B.getInt64Ty(), g, true);
    v = B.CreateXor(v, B.CreateShl(v, B.getInt64(3)));
    v = B.CreateAdd(v, B.getInt64(0x2545f491));
    v = B.CreateXor(v, B.CreateLShr(v, B.getInt64(5)));
    B.CreateStore(v, g);
}

bool usableIntegerType(Type* t) {
    auto* it = dyn_cast<IntegerType>(t);
    return it && it->getBitWidth() >= 8 && it->getBitWidth() <= 64;
}

// ---------------------------------------------------------------- MBA --------
struct MbaPass : PassInfoMixin<MbaPass> {
    PreservedAnalyses run(Function& F, FunctionAnalysisManager&) {
        std::vector<BinaryOperator*> work;
        for (BasicBlock& BB : F)
            for (Instruction& I : BB)
                if (auto* bin = dyn_cast<BinaryOperator>(&I))
                    if (usableIntegerType(bin->getType())) work.push_back(bin);

        bool changed = false;
        for (BinaryOperator* bin : work) {
            if (bin->use_empty() && !bin->mayHaveSideEffects()) continue;
            if (pick(0, 99) < 20) continue;  // keep the size in check

            IRBuilder<> B(bin);
            Value* a = bin->getOperand(0);
            Value* b = bin->getOperand(1);
            Type* ty = bin->getType();
            Value* sub = nullptr;

            switch (bin->getOpcode()) {
            case Instruction::Add:  // a + b -> (a ^ b) + 2 * (a & b)
                sub = B.CreateAdd(B.CreateXor(a, b),
                                  B.CreateShl(B.CreateAnd(a, b),
                                              ConstantInt::get(ty, 1)));
                break;
            case Instruction::Sub:  // a - b -> (a ^ b) - 2 * (~a & b)
                sub = B.CreateSub(B.CreateXor(a, b),
                                  B.CreateShl(B.CreateAnd(B.CreateNot(a), b),
                                              ConstantInt::get(ty, 1)));
                break;
            case Instruction::Xor:  // a ^ b -> (a | b) - (a & b)
                sub = B.CreateSub(B.CreateOr(a, b), B.CreateAnd(a, b));
                break;
            default:
                break;
            }

            if (sub) {
                bin->replaceAllUsesWith(sub);
                bin->eraseFromParent();
                changed = true;
            }
        }
        return changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }
};

// ---------------------------------------------------------------- BCF --------
struct BcfPass : PassInfoMixin<BcfPass> {
    PreservedAnalyses run(Function& F, FunctionAnalysisManager&) {
        if (F.isDeclaration()) return PreservedAnalyses::all();

        std::vector<BasicBlock*> blocks;
        for (BasicBlock& BB : F) blocks.push_back(&BB);

        bool changed = false;
        for (BasicBlock* BB : blocks) {
            if (BB == &F.getEntryBlock()) continue;  // keep the entry simple
            if (BB->isEHPad() || BB->isLandingPad()) continue;
            if (BB->getTerminator() == nullptr) continue;
            if (BB->size() < 2) continue;
            if (pick(0, 99) >= 60) continue;  // about 60% of the blocks

            // Split after the first instruction.
            BasicBlock::iterator splitAt = BB->begin();
            ++splitAt;
            if (splitAt == BB->end()) continue;
            if (isa<PHINode>(&*splitAt)) continue;

            BasicBlock* tail = BB->splitBasicBlock(splitAt, "obf.tail");
            BasicBlock* bogus =
                BasicBlock::Create(F.getContext(), "obf.bogus", &F, tail);

            // The dead block must not reach the tail: values defined in the
            // first half would stop dominating the tail. It ends in
            // `unreachable`, so it adds no predecessor.
            IRBuilder<> Bbogus(bogus);
            junk(Bbogus, *F.getParent());
            Bbogus.CreateUnreachable();

            Instruction* oldTerm = BB->getTerminator();
            IRBuilder<> B(oldTerm);  // insert before the terminator
            Value* cond = opaqueTrue(B, *F.getParent());
            B.CreateCondBr(cond, tail, bogus);
            oldTerm->eraseFromParent();
            changed = true;
        }
        return changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }
};

// ---------------------------------------------------------------- CFF --------
struct CffPass : PassInfoMixin<CffPass> {
    PreservedAnalyses run(Function& F, FunctionAnalysisManager&) {
        if (F.isDeclaration()) return PreservedAnalyses::all();
        if (F.hasPersonalityFn()) return PreservedAnalyses::all();

        unsigned count = 0;
        for (BasicBlock& BB : F) {
            ++count;
            if (isa<PHINode>(BB.begin())) return PreservedAnalyses::all();
            if (BB.isEHPad()) return PreservedAnalyses::all();
            for (Instruction& I : BB)
                if (isa<InvokeInst>(I) || isa<CallBrInst>(I) ||
                    isa<IndirectBrInst>(I) || isa<ResumeInst>(I))
                    return PreservedAnalyses::all();
        }
        /* A one-block function has no branch to flatten, so split the body
         * away from the entry first. It then runs as a two-state machine with
         * a real dispatcher, like the larger functions. */
        if (count == 1) {
            Instruction* only = F.getEntryBlock().getTerminator();
            if (only == nullptr) return PreservedAnalyses::all();
            F.getEntryBlock().splitBasicBlock(only);
            count = 2;
        }
        if (count < 2 || count > 600) return PreservedAnalyses::all();

        Module& M = *F.getParent();
        LLVMContext& C = F.getContext();
        BasicBlock& entry = F.getEntryBlock();

        // Blocks that take part in the state machine.
        std::vector<BasicBlock*> flat;
        for (BasicBlock& BB : F)
            if (&BB != &entry) flat.push_back(&BB);
        if (flat.empty()) return PreservedAnalyses::all();

        // Shuffled ids, so the state values do not follow the block order.
        std::vector<int> idOf(flat.size());
        for (size_t i = 0; i < flat.size(); i++) idOf[i] = (int)i;
        for (size_t i = idOf.size(); i > 1; i--)
            std::swap(idOf[i - 1], idOf[pick(0, (unsigned)i - 1)]);

        auto indexOf = [&](BasicBlock* b) -> int {
            for (size_t i = 0; i < flat.size(); i++)
                if (flat[i] == b) return (int)i;
            return -1;
        };

        // The entry block must end in a plain branch into the machine.
        Instruction* entryTerm = entry.getTerminator();
        if (entryTerm == nullptr) return PreservedAnalyses::all();
        auto* entryBr = dyn_cast<BranchInst>(entryTerm);
        if (entryBr == nullptr || !entryBr->isUnconditional())
            return PreservedAnalyses::all();

        // State slot at the top of the entry block.
        IRBuilder<> Btop(&*entry.getFirstInsertionPt());

        // Control-flow encryption: the state is written as (id XOR key).
        // The key comes from a mutable global, so the optimizer cannot fold
        // it. It is mixed again after every call, so each run differs.
        GlobalVariable* keyG = obfGlobal(M, "__sc_cfe_key", 0x6a09e667f3bcc909ULL);
        Value* kraw = Btop.CreateLoad(Btop.getInt64Ty(), keyG, true);
        Value* kmix = Btop.CreateXor(kraw, Btop.CreateLShr(kraw, Btop.getInt64(17)));
        AllocaInst* key = Btop.CreateAlloca(Type::getInt32Ty(C), nullptr, "obf.key");
        Btop.CreateStore(Btop.CreateTrunc(kmix, Type::getInt32Ty(C)), key);
        Btop.CreateStore(Btop.CreateAdd(kraw, Btop.getInt64(0x9e3779b97f4a7c15ULL)), keyG);

        AllocaInst* state = Btop.CreateAlloca(Type::getInt32Ty(C), nullptr, "obf.state");

        // Store a sealed block id.
        auto sealed = [&](IRBuilder<>& B, int id) {
            Value* k = B.CreateLoad(B.getInt32Ty(), key, true);
            return B.CreateXor(B.getInt32(id), k, "obf.sealed");
        };

        // Dispatcher.
        BasicBlock* dispatch = BasicBlock::Create(C, "obf.dispatch", &F,
                                                  entry.getNextNode());

        // Rewrite the terminators to go through the dispatcher.
        std::vector<BasicBlock*> done;
        for (BasicBlock* BB : flat) {
            Instruction* term = BB->getTerminator();
            if (term == nullptr) continue;
            if (isa<ReturnInst>(term) || isa<UnreachableInst>(term)) continue;

            if (auto* br = dyn_cast<BranchInst>(term)) {
                IRBuilder<> B(term);
                if (br->isUnconditional()) {
                    int s = indexOf(br->getSuccessor(0));
                    if (s < 0) continue;
                    B.CreateStore(sealed(B, idOf[s]), state);
                } else {
                    int t = indexOf(br->getSuccessor(0));
                    int f = indexOf(br->getSuccessor(1));
                    if (t < 0 || f < 0) continue;
                    Value* next = B.CreateSelect(br->getCondition(),
                                                 sealed(B, idOf[t]),
                                                 sealed(B, idOf[f]), "obf.next");
                    B.CreateStore(next, state);
                }
                B.CreateBr(dispatch);
                term->eraseFromParent();
                done.push_back(BB);
            } else if (auto* sw = dyn_cast<SwitchInst>(term)) {
                IRBuilder<> B(term);
                int def = indexOf(sw->getDefaultDest());
                if (def < 0) continue;
                Value* next = sealed(B, idOf[def]);
                bool ok = true;
                for (auto& c : sw->cases()) {
                    int s = indexOf(c.getCaseSuccessor());
                    if (s < 0) { ok = false; break; }
                    Value* eq = B.CreateICmpEQ(sw->getCondition(), c.getCaseValue());
                    next = B.CreateSelect(eq, sealed(B, idOf[s]), next, "obf.sw");
                }
                if (!ok) continue;
                B.CreateStore(next, state);
                B.CreateBr(dispatch);
                term->eraseFromParent();
                done.push_back(BB);
            }
        }

        // Entry sets the first state and jumps in.
        int first = indexOf(entryBr->getSuccessor(0));
        if (first < 0) return PreservedAnalyses::all();
        IRBuilder<> Be(entryTerm);
        Be.CreateStore(sealed(Be, idOf[first]), state);
        Be.CreateBr(dispatch);
        entryTerm->eraseFromParent();

        // Dispatcher: unseal the state, then switch on it.
        IRBuilder<> Bd(dispatch);
        Value* cur = Bd.CreateLoad(Bd.getInt32Ty(), state, "obf.cur");
        Value* kd = Bd.CreateLoad(Bd.getInt32Ty(), key, true);
        Value* plain = Bd.CreateXor(cur, kd, "obf.plain");
        SwitchInst* sw = Bd.CreateSwitch(plain, dispatch, (unsigned)flat.size());
        for (size_t i = 0; i < flat.size(); i++)
            sw->addCase(Bd.getInt32(idOf[i]), flat[i]);

        (void)M;
        return PreservedAnalyses::none();
    }
};

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
    return {LLVM_PLUGIN_API_VERSION, "SigCheckObf", "1.0",
            [](PassBuilder& PB) {
                PB.registerPipelineParsingCallback(
                    [](StringRef name, FunctionPassManager& FPM,
                       ArrayRef<PassBuilder::PipelineElement>) {
                        if (name == "mba") { FPM.addPass(MbaPass()); return true; }
                        if (name == "bcf") { FPM.addPass(BcfPass()); return true; }
                        if (name == "cff") { FPM.addPass(CffPass()); return true; }
                        return false;
                    });
            }};
}
