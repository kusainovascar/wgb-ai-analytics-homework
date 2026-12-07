'use strict';

/**
 * scripts/compare_rag_quality.js
 * Оффлайн-скрипт для снятия baseline («до») и локальной оценки покрытия подготовленных обновлений («после»).
 * ВАЖНО: проверка ключевых слов и локального policy.fallback НЕ заменяет фактическую семантическую оценку
 * живого RAG/Vector Store OpenAI (для которой требуется платный запуск OpenAI Responses API).
 *
 * Использование:
 *   node scripts/compare_rag_quality.js --save-baseline
 *   node scripts/compare_rag_quality.js --staged --compare
 */

const fs = require('fs');
const path = require('path');

const BASE_DIR = path.resolve(__dirname, '..');
const DATASET_PATH = path.join(BASE_DIR, 'rag_eval', 'eval_dataset.json');
const BASELINE_PATH = path.join(BASE_DIR, 'rag_eval', 'baseline_before.json');
const STAGED_DIR = path.join(BASE_DIR, 'rag_eval', 'kb_staged_updates');

const policy = require('../assistant-policy');
const store = require('../data/store');

const IDK_PHRASES = [
  'нет информации',
  'не знаю',
  'не могу подтвердить',
  'недостаточно сведений',
];

function loadStagedArticles() {
  if (!fs.existsSync(STAGED_DIR)) return [];
  const files = fs.readdirSync(STAGED_DIR).filter((f) => f.endsWith('.md'));
  return files.map((file) => {
    const raw = fs.readFileSync(path.join(STAGED_DIR, file), 'utf-8');
    const lines = raw.split(/\r?\n/);
    const title = (lines[0] || file).replace(/^#\s*/, '').trim();
    const catLine = lines.find((l) => l.startsWith('**Категория:**')) || '';
    const kwLine = lines.find((l) => l.startsWith('**Ключевые слова:**')) || '';
    const category = catLine.replace('**Категория:**', '').trim() || 'Дополнительно';
    const keywords = kwLine
      .replace('**Ключевые слова:**', '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const content = lines
      .filter((l) => !l.startsWith('#') && !l.startsWith('**'))
      .join(' ')
      .replace(/\s+/g, ' ')
      .trim();
    return {
      id: path.basename(file, '.md'),
      category,
      title,
      content,
      keywords,
      status: 'verified',
      isPublic: true,
    };
  });
}

function searchContext(query, context) {
  const text = (query || '').toLowerCase().trim();
  const words = text.match(/[\p{L}]{3,}/gu) || [];
  return (context.knowledgeBase || [])
    .map((item) => {
      let score = 0;
      const title = (item.title || '').toLowerCase();
      const content = (item.content || '').toLowerCase();
      const category = (item.category || '').toLowerCase();
      const keywords = (item.keywords || []).map((k) => k.toLowerCase());
      for (const kw of keywords) {
        if (text.includes(kw)) score += 3;
      }
      for (const w of words) {
        if (title.includes(w)) score += 2;
        if (category.includes(w)) score += 1;
        if (content.includes(w)) score += 1;
      }
      return { item, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .map((x) => x.item);
}

function evaluateQuestion(item, context) {
  const kbMatches = searchContext(item.question, context);
  const fallbackRes = policy.fallback(item.question, context, {});
  const replyLower = (fallbackRes.reply || '').toLowerCase();
  const isIdk = IDK_PHRASES.some((p) => replyLower.includes(p));

  const expected = item.expected_keywords || [];
  const matchedKeywords = expected.filter((kw) =>
    replyLower.includes(kw.toLowerCase()) ||
    kbMatches.some((m) => (m.content + ' ' + m.title).toLowerCase().includes(kw.toLowerCase()))
  );

  const hasExpectedKeywords = expected.length === 0 ? true : matchedKeywords.length > 0;
  const isCoveredLocally = !isIdk && kbMatches.length > 0 && hasExpectedKeywords;

  return {
    id: item.id,
    topic: item.topic || 'real_log',
    question: item.question,
    kbHitsCount: kbMatches.length,
    topKbTitle: kbMatches[0]?.title || null,
    isCoveredLocally,
    isFallbackOrNoMatch: !isCoveredLocally,
    matchedKeywordsCount: matchedKeywords.length,
    expectedKeywordsCount: expected.length,
    replyPreview: (fallbackRes.reply || '').slice(0, 180),
  };
}

function estimatePaidEvalCost(totalQuestions) {
  // Оценка для gpt-4o-mini + file_search: ~2500 input tokens и ~300 output tokens на вопрос
  const inputTokens = totalQuestions * 2500;
  const outputTokens = totalQuestions * 300;
  const llmUsd = (inputTokens / 1e6) * 0.15 + (outputTokens / 1e6) * 0.60;
  const fileSearchUsd = (totalQuestions / 1000) * 2.50;
  return {
    totalQuestions,
    estimatedInputTokens: inputTokens,
    estimatedOutputTokens: outputTokens,
    estimatedLlmUsd: Number(llmUsd.toFixed(5)),
    estimatedFileSearchUsd: Number(fileSearchUsd.toFixed(5)),
    estimatedTotalUsd: Number((llmUsd + fileSearchUsd).toFixed(4)),
  };
}

function runEvaluation({ includeStaged = false } = {}) {
  const dataset = JSON.parse(fs.readFileSync(DATASET_PATH, 'utf-8'));
  const baseContext = store.getPublicAssistantContext();
  const staged = includeStaged ? loadStagedArticles() : [];
  const context = {
    ...baseContext,
    knowledgeBase: [...baseContext.knowledgeBase, ...staged],
  };

  const realItems = (dataset.real_cases || []).map((r) => ({
    id: r.id,
    topic: 'real_fallback',
    question: r.question_anonymized,
    expected_keywords: [],
  }));
  const syntheticItems = dataset.synthetic_test_set || [];

  const realResults = realItems.map((item) => evaluateQuestion(item, context));
  const syntheticResults = syntheticItems.map((item) => evaluateQuestion(item, context));

  const synthTotal = syntheticResults.length;
  const synthFallbackCount = syntheticResults.filter((r) => r.isFallbackOrNoMatch).length;
  const synthCoveredCount = synthTotal - synthFallbackCount;

  return {
    generatedAt: new Date().toISOString(),
    mode: includeStaged ? 'staged_preview' : 'baseline_current_kb',
    note: 'Локальная проверка покрытия ключевых слов и policy.fallback (не является фактической точностью RAG/Vector Store OpenAI).',
    knowledgeArticlesCount: context.knowledgeBase.length,
    stagedArticlesLoaded: staged.length,
    realCasesEvaluated: realResults.length,
    syntheticTotal: synthTotal,
    syntheticCoveredCount: synthCoveredCount,
    syntheticFallbackCount: synthFallbackCount,
    syntheticCoveragePercent: synthTotal > 0 ? Number(((synthCoveredCount / synthTotal) * 100).toFixed(1)) : 0,
    paidOpenAiEvalEstimate: estimatePaidEvalCost(realResults.length + synthTotal),
    realResults,
    syntheticResults,
  };
}

function main() {
  const args = new Set(process.argv.slice(2));
  const includeStaged = args.has('--staged');
  const current = runEvaluation({ includeStaged });

  if (args.has('--save-baseline') && !includeStaged) {
    fs.writeFileSync(BASELINE_PATH, JSON.stringify(current, null, 2), 'utf-8');
    console.log(`Baseline сохранён в ${BASELINE_PATH}`);
  }

  console.log('\n=== ЛОКАЛЬНАЯ ОЦЕНКА ПОКРЫТИЯ БЗ (НЕ ФАКТИЧЕСКАЯ ТОЧНОСТЬ OPENAI RAG) ===');
  console.log(`Режим: ${current.mode} | Статей: ${current.knowledgeArticlesCount} (staged: ${current.stagedArticlesLoaded})`);
  console.log(`Реальных/тестовых лог-кейсов: ${current.realCasesEvaluated} (отдельно от синтетических)`);
  console.log(
    `Синтетический набор (ключевые слова): ${current.syntheticCoveredCount}/${current.syntheticTotal} ` +
    `(${current.syntheticCoveragePercent}%), fallback/не покрыто: ${current.syntheticFallbackCount}`
  );
  console.log(
    `Оценка стоимости полного платного OpenAI-замера (${current.paidOpenAiEvalEstimate.totalQuestions} запросов): ` +
    `~$${current.paidOpenAiEvalEstimate.estimatedTotalUsd} USD (не выполнялся)`
  );

  if (args.has('--compare') && fs.existsSync(BASELINE_PATH)) {
    const baseline = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf-8'));
    console.log('\n=== СРАВНЕНИЕ ДО (baseline) / ПОСЛЕ (staged preview) ===');
    console.log(`Статей в БЗ: ${baseline.knowledgeArticlesCount} -> ${current.knowledgeArticlesCount}`);
    console.log(`Локальное покрытие ключевых слов: ${baseline.syntheticCoveragePercent}% -> ${current.syntheticCoveragePercent}%`);

    const baseMap = new Map((baseline.syntheticResults || []).map((r) => [r.id, r]));
    for (const row of current.syntheticResults) {
      const prev = baseMap.get(row.id);
      const beforeStatus = prev?.isFallbackOrNoMatch ? 'NOT_COVERED' : 'COVERED_KW';
      const afterStatus = row.isFallbackOrNoMatch ? 'NOT_COVERED' : 'COVERED_KW';
      console.log(`  [${row.id}] ${row.topic}: ${beforeStatus} -> ${afterStatus} (top: ${row.topKbTitle || 'none'})`);
    }
  }
}

main();
